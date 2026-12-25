use std::borrow::Cow;
use std::fmt;
use std::fs::OpenOptions;
use std::path::PathBuf;
use std::str::FromStr;

use anyhow::{Context, Result, bail};
use serde_json::{Map, Value};
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::fmt::format::{FormatEvent, FormatFields, JsonFields, Writer};
use tracing_subscriber::fmt::{FmtContext, FormattedFields};
use tracing_subscriber::prelude::*;
use tracing_subscriber::registry::LookupSpan;

const LOG_FORMAT_TEXT: &str = "text";
const LOG_FORMAT_JSON: &str = "json";
pub(super) const COMMAND_ERROR_EVENT: &str = "youki.command_error";

enum LogFormat {
    Text,
    Json,
}

/// If in debug mode, default level is debug to get maximum logging
#[cfg(debug_assertions)]
const DEFAULT_LOG_LEVEL: &str = "debug";

/// If not in debug mode, default level is error to get important logs
#[cfg(not(debug_assertions))]
const DEFAULT_LOG_LEVEL: &str = "error";

fn detect_log_format(log_format: Option<&str>) -> Result<LogFormat> {
    match log_format {
        None | Some(LOG_FORMAT_TEXT) => Ok(LogFormat::Text),
        Some(LOG_FORMAT_JSON) => Ok(LogFormat::Json),
        Some(unknown) => bail!("unknown log format: {}", unknown),
    }
}

fn detect_log_level(input: Option<String>, is_debug: bool) -> Result<Level> {
    // We keep the `debug` flag for backward compatibility, but use `log-level`
    // as the main way to set the log level due to the flexibility. If both are
    // specified, `log-level` takes precedence.
    let log_level: Cow<str> = match input {
        None if is_debug => "debug".into(),
        None => DEFAULT_LOG_LEVEL.into(),
        Some(level) => level.into(),
    };

    Ok(Level::from_str(log_level.as_ref())?)
}

#[derive(Debug, Default)]
pub struct ObservabilityConfig {
    pub is_exec: bool,
    pub log_debug_flag: bool,
    pub log_level: Option<String>,
    pub log_file: Option<PathBuf>,
    pub log_format: Option<String>,
    #[allow(dead_code)]
    pub systemd_log: bool,
}

impl From<&crate::Opts> for ObservabilityConfig {
    fn from(opts: &crate::Opts) -> Self {
        Self {
            is_exec: matches!(
                &opts.subcmd,
                Some(crate::YoukiSubCommand::Common(cmd)) if matches!(cmd.as_ref(), liboci_cli::CommonCmd::Exec(_))
            ),
            log_debug_flag: opts.global.debug,
            log_level: opts.youki_extend.log_level.to_owned(),
            log_file: opts.global.log.to_owned(),
            log_format: opts.global.log_format.to_owned(),
            systemd_log: opts.youki_extend.systemd_log,
        }
    }
}

pub fn init<T>(config: T) -> Result<()>
where
    T: Into<ObservabilityConfig>,
{
    let config = config.into();
    let default_level = config.log_level.is_none() && !config.log_debug_flag;
    let level = detect_log_level(config.log_level, config.log_debug_flag)
        .with_context(|| "failed to parse log level")?;
    let log_level_filter = tracing_subscriber::filter::LevelFilter::from(level);
    let log_format = detect_log_format(config.log_format.as_deref())
        .with_context(|| "failed to detect log format")?;

    #[cfg(debug_assertions)]
    let journald = true;
    #[cfg(not(debug_assertions))]
    let journald = config.systemd_log;

    let systemd_journald = if journald {
        match tracing_journald::layer() {
            Ok(layer) => Some(layer.with_syslog_identifier("youki".to_string())),
            Err(err) => {
                // Do not fail if we can't open syslog, just print a warning.
                // This is the case in, e.g., docker-in-docker.
                eprintln!("failed to initialize syslog logging: {:?}", err);
                None
            }
        }
    } else {
        None
    };
    let subscriber = tracing_subscriber::registry()
        .with(log_level_filter)
        .with(systemd_journald);

    // I really dislike how we have to specify individual branch for each
    // combination, but I can't find any better way to do this. The tracing
    // crate makes it hard to build a single format layer with different
    // conditions.
    match (config.log_file.as_ref(), log_format) {
        (None, LogFormat::Text) => {
            // Text to stderr
            subscriber
                .with(
                    tracing_subscriber::fmt::layer()
                        // TODO: consider making colors configurable
                        // https://github.com/youki-dev/youki/issues/3435
                        .with_ansi(false)
                        .without_time()
                        .with_writer(std::io::stderr),
                )
                .try_init()
                .map_err(|e| anyhow::anyhow!("failed to init logger: {}", e))?;
        }
        (None, LogFormat::Json) => {
            // JSON to stderr
            subscriber
                .with(
                    tracing_subscriber::fmt::layer()
                        .fmt_fields(JsonFields::new())
                        .event_format(JsonFormatter)
                        .with_writer(std::io::stderr),
                )
                .try_init()
                .map_err(|e| anyhow::anyhow!("failed to init logger: {}", e))?;
        }
        (Some(path), LogFormat::Text) => {
            // Log file with text format
            let file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .with_context(|| "failed to open log file")?;
            subscriber
                .with(tracing_subscriber::fmt::layer().with_writer(file))
                .try_init()
                .map_err(|e| anyhow::anyhow!("failed to init logger: {}", e))?;
        }
        (Some(path), LogFormat::Json) => {
            // Podman parses the entire exec log as one JSON object. Send only
            // the final CLI error to this file unless verbose logs were requested.
            let only_command_error = config.is_exec && (default_level || level == Level::ERROR);
            let file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .with_context(|| "failed to open log file")?;
            subscriber
                .with(
                    tracing_subscriber::fmt::layer()
                        .fmt_fields(JsonFields::new())
                        .event_format(JsonFormatter)
                        .with_writer(file)
                        .with_filter(tracing_subscriber::filter::filter_fn(move |meta| {
                            !only_command_error || meta.name() == COMMAND_ERROR_EVENT
                        })),
                )
                .try_init()
                .map_err(|e| anyhow::anyhow!("failed to init logger: {}", e))?;
        }
    }

    Ok(())
}

// Runc-compatible log format in Json
struct JsonFormatter;

impl<S, N> FormatEvent<S, N> for JsonFormatter
where
    S: Subscriber + for<'lookup> LookupSpan<'lookup>,
    N: for<'writer> FormatFields<'writer> + 'static,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        let metadata = event.metadata();

        let mut visitor = JsonVisitor::default();
        event.record(&mut visitor);

        let mut root = Map::new();

        let time = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
        root.insert("time".to_owned(), Value::String(time));
        root.insert(
            "level".to_owned(),
            Value::String(level_value(metadata.level()).to_owned()),
        );

        let msg = if visitor.fields.is_empty() {
            visitor.message
        } else {
            let fields = visitor
                .fields
                .iter()
                .map(|(key, value)| format!("{key}={value}"))
                .collect::<Vec<_>>()
                .join(", ");
            format!("{0}, {fields}", visitor.message)
        };
        root.insert("msg".to_owned(), Value::String(msg));

        root.insert(
            "target".to_owned(),
            Value::String(metadata.target().to_owned()),
        );

        if let Some(span) = ctx.lookup_current() {
            let mut span_map = Map::new();
            if let Some(formatted) = span.extensions().get::<FormattedFields<N>>()
                && let Ok(fields) = serde_json::from_str::<Map<String, Value>>(formatted.as_str())
            {
                span_map.extend(fields);
            }
            span_map.insert("name".to_owned(), Value::String(span.name().to_owned()));
            root.insert("span".to_owned(), Value::Object(span_map));
        }

        let line = serde_json::to_string(&Value::Object(root)).map_err(|_| fmt::Error)?;

        writeln!(writer, "{line}")
    }
}

fn level_value(l: &Level) -> &'static str {
    // return runc(logrus)-compatible string
    match *l {
        Level::ERROR => "error",
        Level::WARN => "warning",
        Level::INFO => "info",
        Level::DEBUG => "debug",
        Level::TRACE => "trace",
    }
}

#[derive(Default)]
struct JsonVisitor {
    message: String,
    fields: Vec<(String, String)>,
}

impl JsonVisitor {
    fn insert(&mut self, field: String, value: String) {
        self.fields.push((field, value));
    }
}

impl Visit for JsonVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message = value.to_owned();
        } else {
            self.insert(field.name().to_owned(), format!("{value:?}"));
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if field.name() == "message" {
            self.message = format!("{value:?}");
        } else {
            self.insert(field.name().to_owned(), format!("{value:?}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use libcontainer::test_utils::TestCallbackError;

    use super::*;

    #[test]
    fn test_detect_log_level() {
        let test = vec![
            ("error", tracing::Level::ERROR),
            ("warn", tracing::Level::WARN),
            ("info", tracing::Level::INFO),
            ("debug", tracing::Level::DEBUG),
            ("trace", tracing::Level::TRACE),
        ];
        for (input, expected) in test {
            assert_eq!(
                detect_log_level(Some(input.to_string()), false)
                    .expect("failed to parse log level"),
                expected
            )
        }
        assert_eq!(
            detect_log_level(None, true).expect("failed to parse log level"),
            tracing::Level::DEBUG
        );
        // Invalid log level should fail the parse
        assert!(detect_log_level(Some("invalid".to_string()), false).is_err());
    }

    #[test]
    fn test_detect_log_level_default() {
        if cfg!(debug_assertions) {
            assert_eq!(
                detect_log_level(None, false).unwrap(),
                tracing::Level::DEBUG
            )
        } else {
            assert_eq!(
                detect_log_level(None, false).unwrap(),
                tracing::Level::ERROR
            )
        }
    }

    #[test]
    fn test_init_many_times() -> Result<()> {
        let cb = || {
            let temp_dir = tempfile::tempdir().expect("failed to create temp dir");
            let log_file = Path::join(temp_dir.path(), "test.log");
            let config = ObservabilityConfig {
                log_file: Some(log_file),
                ..Default::default()
            };
            init(config).map_err(|err| TestCallbackError::Other(err.into()))?;
            Ok(())
        };
        libcontainer::test_utils::test_in_child_process(cb)
            .with_context(|| "failed the first init tracing")?;
        libcontainer::test_utils::test_in_child_process(cb)
            .with_context(|| "failed the second init tracing")?;
        Ok(())
    }

    #[test]
    fn test_higher_loglevel_no_log() -> Result<()> {
        libcontainer::test_utils::test_in_child_process(|| {
            let temp_dir = tempfile::tempdir().expect("failed to create temp dir");
            let log_file = Path::join(temp_dir.path(), "test.log");
            // Note, we can only init the tracing once, so we have to test in a
            // single unit test. The orders are important here.
            let config = ObservabilityConfig {
                log_file: Some(log_file.clone()),
                log_level: Some("error".to_string()),
                ..Default::default()
            };
            init(config).map_err(|err| TestCallbackError::Other(err.into()))?;
            assert!(
                log_file
                    .as_path()
                    .metadata()
                    .expect("failed to get logfile metadata")
                    .len()
                    == 0,
                "a new logfile should be empty"
            );
            // Test that info level is not logged into the logfile because we set the log level to error.
            tracing::info!("testing this");
            if log_file
                .as_path()
                .metadata()
                .map_err(|err| format!("failed to get logfile metadata: {err:?}"))?
                .len()
                != 0
            {
                let data = std::fs::read_to_string(&log_file)
                    .map_err(|err| format!("failed to read the logfile: {err:?}"))?;
                Err(TestCallbackError::Custom(format!(
                    "info level should not be logged into the logfile, but got: {data}"
                )))?;
            }

            Ok(())
        })?;

        Ok(())
    }

    #[test]
    fn test_logfile_appends_across_runs() -> Result<()> {
        let dir = tempfile::tempdir()?;
        for format in [LOG_FORMAT_TEXT, LOG_FORMAT_JSON] {
            let path = dir.path().join(format);
            for message in ["first run", "second run"] {
                libcontainer::test_utils::test_in_child_process(|| {
                    init(ObservabilityConfig {
                        log_file: Some(path.clone()),
                        log_format: Some(format.to_owned()),
                        ..Default::default()
                    })
                    .map_err(|err| TestCallbackError::Other(err.into()))?;
                    tracing::error!("{message}");
                    Ok(())
                })?;
            }

            let data = std::fs::read_to_string(path)?;
            let lines: Vec<_> = data.lines().collect();
            assert_eq!(lines.len(), 2, "{format}: {data}");
            assert!(lines[0].contains("first run"));
            assert!(lines[1].contains("second run"));
        }
        Ok(())
    }

    #[test]
    fn test_json_logfile() -> Result<()> {
        libcontainer::test_utils::test_in_child_process(|| {
            let temp_dir = tempfile::tempdir().expect("failed to create temp dir");
            let log_file = Path::join(temp_dir.path(), "test.log");
            // Note, we can only init the tracing once, so we have to test in a
            // single unit test. The orders are important here.
            let config = ObservabilityConfig {
                log_file: Some(log_file.clone()),
                log_format: Some(LOG_FORMAT_JSON.to_owned()),
                ..Default::default()
            };
            init(config).map_err(|err| TestCallbackError::Other(err.into()))?;
            assert!(
                log_file
                    .as_path()
                    .metadata()
                    .expect("failed to get logfile metadata")
                    .len()
                    == 0,
                "a new logfile should be empty"
            );
            // Test that the message logged is actually JSON format.
            tracing::error!("testing json log");
            let data = std::fs::read_to_string(&log_file)
                .map_err(|err| format!("failed to read the logfile: {err:?}"))?;
            if data.is_empty() {
                Err("logfile should not be empty")?;
            }
            let log_data = serde_json::from_str::<serde_json::Value>(&data)
                .map_err(|err| format!("failed to parse {data}: {err:?}"))?;
            // runc(-compatible) log has the following fields.
            assert!(log_data.get("time").is_some());
            assert_eq!(
                log_data.get("msg").and_then(|v| v.as_str()),
                Some("testing json log")
            );
            assert_eq!(
                log_data.get("level").and_then(|v| v.as_str()),
                Some("error")
            );
            assert!(log_data.get("span").is_none());
            Ok(())
        })?;

        Ok(())
    }

    #[test]
    fn test_json_logfile_includes_current_span() -> Result<()> {
        libcontainer::test_utils::test_in_child_process(|| {
            let temp_dir = tempfile::tempdir().expect("failed to create temp dir");
            let log_file = Path::join(temp_dir.path(), "test_span.log");
            let config = ObservabilityConfig {
                log_file: Some(log_file.clone()),
                log_format: Some(LOG_FORMAT_JSON.to_owned()),
                ..Default::default()
            };
            init(config).map_err(|err| TestCallbackError::Other(err.into()))?;
            let span = tracing::error_span!("handle_foreground", init_pid = 42, label = "demo");
            let _guard = span.enter();
            tracing::error!("inside span");
            let data = std::fs::read_to_string(&log_file)
                .map_err(|err| format!("failed to read the logfile: {err:?}"))?;
            let log_data = serde_json::from_str::<serde_json::Value>(&data)
                .map_err(|err| format!("failed to parse {data}: {err:?}"))?;
            assert_eq!(
                log_data.get("msg").and_then(|v| v.as_str()),
                Some("inside span")
            );
            let span_data = log_data
                .get("span")
                .and_then(|v| v.as_object())
                .unwrap_or_else(|| panic!("expected span object in json log, got: {data}"));
            assert_eq!(
                span_data.get("name").and_then(|v| v.as_str()),
                Some("handle_foreground")
            );
            assert_eq!(span_data.get("init_pid").and_then(|v| v.as_i64()), Some(42));
            assert_eq!(
                span_data.get("label").and_then(|v| v.as_str()),
                Some("demo")
            );
            Ok(())
        })?;

        Ok(())
    }

    #[test]
    fn test_json_logfile_nested_spans_emits_current_span_only() -> Result<()> {
        libcontainer::test_utils::test_in_child_process(|| {
            let temp_dir = tempfile::tempdir().expect("failed to create temp dir");
            let log_file = Path::join(temp_dir.path(), "test_nested_span.log");
            let config = ObservabilityConfig {
                log_file: Some(log_file.clone()),
                log_format: Some(LOG_FORMAT_JSON.to_owned()),
                ..Default::default()
            };
            init(config).map_err(|err| TestCallbackError::Other(err.into()))?;
            let outer = tracing::error_span!("outer_span", outer_key = "outer");
            let _outer_guard = outer.enter();
            let inner = tracing::error_span!("inner_span", inner_key = 7);
            let _inner_guard = inner.enter();
            tracing::error!("nested event");
            let data = std::fs::read_to_string(&log_file)
                .map_err(|err| format!("failed to read the logfile: {err:?}"))?;
            let log_data = serde_json::from_str::<serde_json::Value>(&data)
                .map_err(|err| format!("failed to parse {data}: {err:?}"))?;
            let span_data = log_data
                .get("span")
                .and_then(|v| v.as_object())
                .unwrap_or_else(|| panic!("expected span object in json log, got: {data}"));
            assert_eq!(
                span_data.get("name").and_then(|v| v.as_str()),
                Some("inner_span")
            );
            assert_eq!(span_data.get("inner_key").and_then(|v| v.as_i64()), Some(7));
            assert!(span_data.get("outer_key").is_none());
            assert!(log_data.get("spans").is_none());
            Ok(())
        })?;

        Ok(())
    }

    #[test]
    fn test_json_logfile_span_edge_cases() -> Result<()> {
        libcontainer::test_utils::test_in_child_process(|| {
            let temp_dir = tempfile::tempdir().expect("failed to create temp dir");
            let log_file = Path::join(temp_dir.path(), "test_span_edges.log");
            let config = ObservabilityConfig {
                log_file: Some(log_file.clone()),
                log_format: Some(LOG_FORMAT_JSON.to_owned()),
                ..Default::default()
            };
            init(config).map_err(|err| TestCallbackError::Other(err.into()))?;
            {
                let empty_span = tracing::error_span!("empty_span");
                let _guard = empty_span.enter();
                tracing::error!("no fields");
            }
            {
                let shadowed_span =
                    tracing::error_span!("actual_span", name = "user_value", count = 3);
                let _guard = shadowed_span.enter();
                tracing::error!("shadowed name");
            }
            let data = std::fs::read_to_string(&log_file)
                .map_err(|err| format!("failed to read the logfile: {err:?}"))?;
            let lines: Vec<serde_json::Value> = data
                .lines()
                .map(|line| {
                    serde_json::from_str(line)
                        .map_err(|err| format!("failed to parse {line}: {err:?}"))
                })
                .collect::<std::result::Result<_, _>>()?;
            assert_eq!(lines.len(), 2, "expected 2 log lines, got: {data}");
            let empty_span_obj = lines[0]["span"].as_object().expect("missing span object");
            assert_eq!(empty_span_obj.len(), 1);
            assert_eq!(
                empty_span_obj.get("name").and_then(|v| v.as_str()),
                Some("empty_span")
            );
            let shadowed_span_obj = lines[1]["span"].as_object().expect("missing span object");
            assert_eq!(
                shadowed_span_obj.get("name").and_then(|v| v.as_str()),
                Some("actual_span")
            );
            assert_eq!(
                shadowed_span_obj.get("count").and_then(|v| v.as_i64()),
                Some(3)
            );
            Ok(())
        })?;

        Ok(())
    }
}
