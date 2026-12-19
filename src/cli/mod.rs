//! The command line parser both tools use: picocli 4.7.7 (the version in the oracle image's `bin/client`) as
//! upstream's `Globals.createCommandLine` configures it: `@`-files not expanded, POSIX clustered short options not
//! allowed, everything else picocli's defaults (`=` separator, no abbreviations, overwritten options rejected, unknown
//! options allowed as option values, quotes kept).
//!
//! The model is the part of picocli's `CommandSpec` the tools use: options of five types (boolean, `String`, `Integer`,
//! `List<String>`, a converted type such as kcreg's `EndpointType`), at most one positional parameter (a single `String` at index 0 or a `List<String>` at `0..*`), one
//! exclusive `-s`/`-d` argument group, and subcommands. The parse follows `CommandLine.Interpreter` step for step, and
//! every error text is picocli's (`ParameterException` and subclasses), so the exit codes and messages of upstream's
//! `ShortErrorMessageHandler` come out the same.

use std::collections::HashSet;
use std::io::Write;

/// An option's Java type, which decides its arity and value conversion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `boolean`: arity 0, `true`/`false` when attached with `=`.
    Bool,
    /// `String`: arity 1.
    Str,
    /// `Integer`: arity 1, `Integer.valueOf`.
    Int,
    /// `List<String>`: arity 1 per occurrence, values collected.
    List,
    /// A single value of a type with an `ITypeConverter` (`converter = …`): arity 1, stored as the converter's
    /// canonical string.
    Converted(Converter),
}

/// An option's `ITypeConverter`: the Java type's simple name (picocli's error text names it) and the conversion,
/// which gives the canonical value or the converter exception's `toString()`.
#[derive(Clone, Copy)]
pub struct Converter {
    pub type_name: &'static str,
    pub convert: fn(&str) -> std::result::Result<String, String>,
}

impl std::fmt::Debug for Converter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Converter({})", self.type_name)
    }
}

impl PartialEq for Converter {
    fn eq(&self, other: &Self) -> bool {
        self.type_name == other.type_name
    }
}

impl Eq for Converter {}

/// An option's default value (`@Option(defaultValue = …)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefaultValue {
    /// A literal default.
    Literal(&'static str),
    /// `${env:NAME}`: the variable's value when it is set.
    Env(&'static str),
}

/// One `@Option`.
#[derive(Debug, Clone)]
pub struct OptionSpec {
    /// The names in declaration order (`names = {"-a", "--admin-root"}`).
    pub names: &'static [&'static str],
    pub kind: Kind,
    /// `paramLabel()`: `<fieldName>` for these annotations.
    pub label: &'static str,
    /// A member of the exclusive `[-s=<set> | -d=<delete>]...` group (`required = true` inside the group).
    pub group: bool,
    pub default: Option<DefaultValue>,
}

impl OptionSpec {
    /// `longestName()`: the key values are stored under.
    pub fn longest_name(&self) -> &'static str {
        // `ShortestFirst.longestFirst`: a stable sort by length, longest first.
        let mut longest = self.names[0];
        for name in &self.names[1..] {
            if utf16_len(name) > utf16_len(longest) {
                longest = name;
            }
        }
        longest
    }

    /// The declared arity's maximum: 0 for booleans, 1 otherwise.
    fn arity_max(&self) -> usize {
        if self.kind == Kind::Bool { 0 } else { 1 }
    }

    /// `optionDescription("", this, -1)`.
    fn describe(&self) -> String {
        format!("option '{}'", self.longest_name())
    }

    /// `optionDescription("", this, 0)`: with the parameter label when the option takes a value.
    fn describe_param(&self) -> String {
        if self.arity_max() > 0 {
            format!("option '{}' ({})", self.longest_name(), self.label)
        } else {
            self.describe()
        }
    }
}

/// The command's positional parameter, if any.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Positional {
    None,
    /// `@Parameters(arity = "0..1") String`: index 0.
    Single {
        label: &'static str,
    },
    /// `@Parameters List<String>`: index `0..*`, arity `0..1` per position.
    List {
        label: &'static str,
    },
}

/// One command (`@Command`) with its options in picocli's registration order (superclass members first, fields
/// before methods): that order is the order of "Possible solutions".
#[derive(Debug, Clone)]
pub struct CommandSpec {
    pub name: &'static str,
    pub options: Vec<OptionSpec>,
    pub positional: Positional,
    pub subcommands: Vec<CommandSpec>,
}

impl CommandSpec {
    /// `optionsMap()`: every name of every option.
    fn option_names(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.options.iter().flat_map(|o| o.names.iter().copied())
    }

    fn find_option(&self, name: &str) -> Option<&OptionSpec> {
        self.options.iter().find(|o| o.names.contains(&name))
    }

    fn find_subcommand(&self, name: &str) -> Option<&CommandSpec> {
        self.subcommands.iter().find(|s| s.name == name)
    }

    /// `CommandSpec.resemblesOption`.
    pub fn resembles_option(&self, arg: &str) -> bool {
        if utf16_len(arg) == 1 {
            return false;
        }
        if java_long_decodes(arg) || java_double_parses(arg) {
            return false;
        }
        if self.options.is_empty() {
            return arg.starts_with('-');
        }
        let arg: Vec<u16> = arg.encode_utf16().collect();
        let mut count = 0usize;
        let mut names = 0usize;
        for name in self.option_names() {
            names += 1;
            let name: Vec<u16> = name.encode_utf16().collect();
            count += arg.iter().zip(&name).take_while(|(a, b)| a == b).count();
        }
        count > 0 && count * 10 >= names * 9
    }

    /// `findVisibleOptionNamesWithPrefix`.
    fn option_names_with_prefix(&self, prefix: &str) -> Vec<&'static str> {
        self.option_names().filter(|name| strip_prefix(name).starts_with(prefix)).collect()
    }
}

/// A parsed option value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Bool(bool),
    Str(String),
    Int(i32),
    List(Vec<String>),
}

/// What the parser matched for one command of the chain.
#[derive(Debug, Clone)]
pub struct ParsedCommand {
    pub name: &'static str,
    /// `qualifiedName()`: `kcadm.sh config credentials`.
    pub qualified_name: String,
    /// Option values by longest name, in the order they were first set (defaults included).
    pub values: Vec<(&'static str, Value)>,
    /// The `-s`/`-d` group's matches in command line order: (longest name, value).
    pub group: Vec<(&'static str, String)>,
    pub positionals: Vec<String>,
    pub subcommand: Option<Box<ParsedCommand>>,
}

impl ParsedCommand {
    fn new(name: &'static str, qualified_name: String) -> Self {
        Self { name, qualified_name, values: Vec::new(), group: Vec::new(), positionals: Vec::new(), subcommand: None }
    }

    pub fn value(&self, name: &str) -> Option<&Value> {
        self.values.iter().find(|(n, _)| *n == name).map(|(_, v)| v)
    }

    /// A `String` (or `Integer`, as text) option's value.
    pub fn str(&self, name: &str) -> Option<&str> {
        match self.value(name) {
            Some(Value::Str(s)) => Some(s),
            _ => None,
        }
    }

    pub fn int(&self, name: &str) -> Option<i32> {
        match self.value(name) {
            Some(Value::Int(i)) => Some(*i),
            _ => None,
        }
    }

    pub fn flag(&self, name: &str) -> bool {
        matches!(self.value(name), Some(Value::Bool(true)))
    }

    pub fn list(&self, name: &str) -> &[String] {
        match self.value(name) {
            Some(Value::List(l)) => l,
            _ => &[],
        }
    }

    /// The last command of the chain: the one picocli's default `RunLast` strategy executes.
    pub fn leaf(&self) -> &ParsedCommand {
        let mut cmd = self;
        while let Some(sub) = &cmd.subcommand {
            cmd = sub;
        }
        cmd
    }

    /// The chain's command names after the root (`["config", "credentials"]`).
    pub fn path(&self) -> Vec<&'static str> {
        let mut path = Vec::new();
        let mut cmd = self;
        while let Some(sub) = &cmd.subcommand {
            path.push(sub.name);
            cmd = sub;
        }
        path
    }

    fn set(&mut self, name: &'static str, value: Value) {
        match self.values.iter_mut().find(|(n, _)| *n == name) {
            Some(slot) => slot.1 = value,
            None => self.values.push((name, value)),
        }
    }
}

/// A successful parse: the command chain and the two process-wide flags upstream keeps in `Globals` (set by every
/// command's `--help` and `-x` setters, so the last one applied wins).
#[derive(Debug, Clone)]
pub struct Parse {
    pub root: ParsedCommand,
    pub help: bool,
    pub dump_trace: bool,
}

/// A picocli `ParameterException`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    pub message: String,
    /// `qualifiedName()` of the command the exception names.
    pub command: String,
    /// The command's own name (`help` gets a different "Try" line).
    pub command_name: &'static str,
    /// `UnmatchedArgumentException.printSuggestions`' line, if any.
    pub suggestions: Option<String>,
}

/// Parses `args` against `root` (whose name is the program name, e.g. `kcadm.sh`); `env` resolves `${env:…}`
/// defaults.
pub fn parse(root: &CommandSpec, args: &[String], env: &dyn Fn(&str) -> Option<String>) -> Result<Parse, ParseError> {
    let mut stack: Vec<String> = args.iter().rev().cloned().collect();
    let mut globals = Globals { help: false, dump_trace: false };
    let mut parser = Parser { total: args.len(), env, globals: &mut globals };
    let parsed = parser.parse_command(root, root.name.to_owned(), &mut stack)?;
    Ok(Parse { root: parsed, help: globals.help, dump_trace: globals.dump_trace })
}

struct Globals {
    help: bool,
    dump_trace: bool,
}

struct Parser<'a> {
    total: usize,
    env: &'a dyn Fn(&str) -> Option<String>,
    globals: &'a mut Globals,
}

/// One `Interpreter`'s state: per command.
struct State<'s> {
    spec: &'s CommandSpec,
    parsed: ParsedCommand,
    position: usize,
    end_of_options: bool,
    initialized: HashSet<&'static str>,
    unmatched: Vec<String>,
    first_unmatched: usize,
}

impl State<'_> {
    fn error(&self, message: impl Into<String>) -> ParseError {
        ParseError {
            message: message.into(),
            command: self.parsed.qualified_name.clone(),
            command_name: self.spec.name,
            suggestions: None,
        }
    }

    /// `varargCanConsumeNextValue` for an option, or for a positional parameter.
    fn can_consume(&self, value: &str, positional: bool) -> bool {
        if self.end_of_options && positional {
            return true;
        }
        if value == "--" {
            return false;
        }
        self.spec.find_subcommand(value).is_none() && !self.is_option(value)
    }

    /// `Interpreter.isOption`.
    fn is_option(&self, arg: &str) -> bool {
        if arg == "--" || self.spec.find_option(arg).is_some() {
            return true;
        }
        if let Some(i) = arg.find('=')
            && i > 0
            && self.spec.find_option(&arg[..i]).is_some()
        {
            return true;
        }
        if utf16_len(arg) > 2 && arg.starts_with('-') {
            let second = arg.chars().nth(1);
            return self.spec.options.iter().any(|o| {
                o.names.iter().any(|n| {
                    let mut chars = n.chars();
                    chars.next() == Some('-') && chars.next() == second && chars.next().is_none()
                })
            });
        }
        false
    }

    /// `handleUnmatchedArgument`.
    fn unmatched(&mut self, total: usize, args: &mut Vec<String>) {
        if let Some(arg) = args.pop() {
            let index = total - args.len() - 1;
            self.first_unmatched = self.first_unmatched.min(index);
            self.unmatched.push(arg);
        }
    }

    /// `UnmatchedArgumentException(commandLine, unmatched)` with its suggestions.
    fn unmatched_error(&self) -> ParseError {
        let list = &self.unmatched;
        let plural = if list.len() == 1 { "" } else { "s" };
        let unknown_option = self.spec.resembles_option(&list[0]);
        let describe = if unknown_option {
            format!("Unknown option{plural}")
        } else {
            let at = if list.len() == 1 { " at" } else { " from" };
            format!("Unmatched argument{plural}{at} index {}", self.first_unmatched)
        };
        let quoted: Vec<String> = list.iter().map(|a| format!("'{a}'")).collect();
        let mut error = self.error(format!("{describe}: {}", quoted.join(", ")));

        let arg = &list[0];
        let suggestions: Vec<String> = if unknown_option {
            let stripped = strip_prefix(arg);
            let units: Vec<u16> = stripped.encode_utf16().take(2).collect();
            let prefix = String::from_utf16_lossy(&units);
            self.spec.option_names_with_prefix(&prefix).into_iter().map(str::to_owned).collect()
        } else if !self.spec.subcommands.is_empty() {
            let names: Vec<&str> = self.spec.subcommands.iter().map(|s| s.name).collect();
            most_similar(arg, &names).into_iter().take(3).map(|s| format!("{} {s}", self.spec.name)).collect()
        } else {
            Vec::new()
        };
        if !suggestions.is_empty() {
            error.suggestions = Some(if unknown_option {
                format!("Possible solutions: {}", suggestions.join(", "))
            } else {
                format!("Did you mean: {}?", suggestions.join(" or "))
            });
        }
        error
    }
}

impl Parser<'_> {
    /// `Interpreter.parse` for one command: its arguments, a subcommand's recursively, then defaults and the
    /// unmatched-arguments check.
    fn parse_command(
        &mut self,
        spec: &CommandSpec,
        qualified_name: String,
        args: &mut Vec<String>,
    ) -> Result<ParsedCommand, ParseError> {
        let mut st = State {
            spec,
            parsed: ParsedCommand::new(spec.name, qualified_name),
            position: 0,
            end_of_options: false,
            initialized: HashSet::new(),
            unmatched: Vec::new(),
            first_unmatched: usize::MAX,
        };
        self.process_arguments(&mut st, args)?;
        // applyDefaultValues
        for option in &spec.options {
            let name = option.longest_name();
            if option.group || st.initialized.contains(name) {
                continue;
            }
            let value = match option.default {
                Some(DefaultValue::Literal(v)) => Some(v.to_owned()),
                Some(DefaultValue::Env(var)) => (self.env)(var),
                None => None,
            };
            if let Some(value) = value {
                let value = match option.kind {
                    Kind::Int => Value::Int(java_parse_int(&value).ok_or_else(|| {
                        st.error(format!("Invalid value for {}: '{value}' is not an int", option.describe()))
                    })?),
                    Kind::List => Value::List(vec![value]),
                    Kind::Bool => Value::Bool(value.eq_ignore_ascii_case("true")),
                    Kind::Str => Value::Str(value),
                    Kind::Converted(c) => Value::Str((c.convert)(&value).map_err(|e| {
                        st.error(format!(
                            "Invalid value for {}: cannot convert '{value}' to {} ({e})",
                            option.describe(),
                            c.type_name
                        ))
                    })?),
                };
                st.parsed.set(name, value);
            }
        }
        if !st.unmatched.is_empty() {
            return Err(st.unmatched_error());
        }
        Ok(st.parsed)
    }

    /// `Interpreter.processArguments`.
    fn process_arguments(&mut self, st: &mut State<'_>, args: &mut Vec<String>) -> Result<(), ParseError> {
        while !args.is_empty() {
            if st.end_of_options {
                return self.process_remainder(st, args);
            }
            let mut arg = args.pop().unwrap();
            if arg == "--" {
                st.end_of_options = true;
                return self.process_remainder(st, args);
            }
            if let Some(sub) = st.spec.find_subcommand(&arg) {
                let qualified = format!("{} {}", st.parsed.qualified_name, sub.name);
                let parsed = self.parse_command(sub, qualified, args)?;
                st.parsed.subcommand = Some(Box::new(parsed));
                return Ok(());
            }
            let mut attached = false;
            if let Some(i) = arg.find('=')
                && i > 0
            {
                let key = &arg[..i];
                if st.spec.find_option(key).is_some() && st.spec.find_option(&arg).is_none() {
                    attached = true;
                    args.push(arg[i + 1..].to_owned());
                    arg = key.to_owned();
                }
            }
            if let Some(option) = st.spec.find_option(&arg) {
                self.apply_option(st, option, attached, args)?;
            } else {
                args.push(arg);
                self.process_positional(st, args)?;
            }
        }
        Ok(())
    }

    fn process_remainder(&mut self, st: &mut State<'_>, args: &mut Vec<String>) -> Result<(), ParseError> {
        while !args.is_empty() {
            self.process_positional(st, args)?;
        }
        Ok(())
    }

    /// `processPositionalParameter`.
    fn process_positional(&mut self, st: &mut State<'_>, args: &mut Vec<String>) -> Result<(), ParseError> {
        let arg = args.last().unwrap().clone();
        if !st.end_of_options && st.spec.resembles_option(&arg) {
            st.unmatched(self.total, args);
            return Ok(());
        }
        let takes = match st.spec.positional {
            Positional::None => false,
            Positional::Single { .. } => st.position == 0,
            Positional::List { .. } => true,
        };
        // arity 0..1: an argument that cannot be a value (an option, `--`, a subcommand) is left alone.
        if takes && st.can_consume(&arg, true) {
            args.pop();
            st.parsed.positionals.push(arg);
            st.position += 1;
        } else {
            st.unmatched(self.total, args);
        }
        Ok(())
    }

    /// `processStandaloneOption` and `applyOption`: one occurrence of `option`; with `attached` its value (after `=`)
    /// is on top of `args`.
    fn apply_option(
        &mut self,
        st: &mut State<'_>,
        option: &OptionSpec,
        attached: bool,
        args: &mut Vec<String>,
    ) -> Result<(), ParseError> {
        let name = option.longest_name();
        let min = if option.kind == Kind::Bool && !attached { 0 } else { 1 };
        // assertNoMissingParameters
        if min > args.len() {
            return Err(st.error(format!("Missing required parameter for {}", option.describe_param())));
        }
        if option.kind == Kind::List {
            let value = args.last().unwrap().clone();
            if !st.can_consume(&value, false) {
                return Err(st.error(format!("Expected parameter for {} but found '{value}'", option.describe())));
            }
            args.pop();
            st.initialized.insert(name);
            match st.parsed.values.iter_mut().find(|(n, _)| *n == name) {
                Some((_, Value::List(list))) => list.push(value),
                _ => st.parsed.set(name, Value::List(vec![value])),
            }
            return Ok(());
        }

        let value = if min == 0 {
            // A boolean flag: no parameter consumed, the value is the opposite of its default (false).
            Value::Bool(true)
        } else {
            let text = args.last().unwrap().clone();
            if !st.can_consume(&text, false) {
                return Err(st.error(format!("Expected parameter for {} but found '{text}'", option.describe())));
            }
            args.pop();
            match option.kind {
                Kind::Bool => {
                    if text.eq_ignore_ascii_case("true") || text.eq_ignore_ascii_case("false") {
                        Value::Bool(text.eq_ignore_ascii_case("true"))
                    } else {
                        return Err(
                            st.error(format!("Invalid value for {}: '{text}' is not a boolean", option.describe()))
                        );
                    }
                }
                Kind::Int => match java_parse_int(&text) {
                    Some(i) => Value::Int(i),
                    None => {
                        return Err(
                            st.error(format!("Invalid value for {}: '{text}' is not an int", option.describe()))
                        );
                    }
                },
                Kind::Converted(c) => match (c.convert)(&text) {
                    Ok(v) => Value::Str(v),
                    Err(e) => {
                        return Err(st.error(format!(
                            "Invalid value for {}: cannot convert '{text}' to {} ({e})",
                            option.describe(),
                            c.type_name
                        )));
                    }
                },
                _ => Value::Str(text),
            }
        };
        if !option.group && st.initialized.contains(name) {
            return Err(st.error(format!("{} should be specified only once", option.describe_param())));
        }
        st.initialized.insert(name);
        match (name, &value) {
            ("--help", Value::Bool(b)) => self.globals.help = *b,
            ("-x", Value::Bool(b)) => self.globals.dump_trace = *b,
            _ => {}
        }
        if option.group
            && let Value::Str(s) = &value
        {
            st.parsed.group.push((name, s.clone()));
        }
        st.parsed.set(name, value);
        Ok(())
    }
}

/// How `ShortErrorMessageHandler` reports a picocli error or an execution exception.
pub struct ErrorReport<'a> {
    pub message: &'a str,
    pub suggestions: Option<&'a str>,
    /// `qualifiedName()` of the command.
    pub command: &'a str,
    /// Its own name: `help` is told "Try 'kcadm.sh help'" without ` --help`.
    pub command_name: &'a str,
    /// A `ParameterException` or `IllegalArgumentException`: the "Try" line and exit code 2; otherwise exit code 1.
    pub invalid_input: bool,
    /// picocli's ANSI colour for the message (`ColorScheme.errorText`).
    pub ansi: bool,
}

impl ErrorReport<'_> {
    /// Writes the report and returns the exit code.
    pub fn write(&self, err: &mut dyn Write) -> i32 {
        if self.ansi {
            let _ = writeln!(err, "\x1b[31m\x1b[1m{}\x1b[21m\x1b[39m\x1b[0m", self.message);
        } else {
            let _ = writeln!(err, "{}", self.message);
        }
        if let Some(line) = self.suggestions {
            let _ = writeln!(err, "{line}");
        }
        if self.invalid_input {
            let help = if self.command_name == "help" { "" } else { " --help" };
            let _ = writeln!(err, "Try '{}{help}' for more information on the available options.", self.command);
            2
        } else {
            1
        }
    }
}

/// `Ansi.AUTO.enabled()` on a Unix JVM 21: `NO_COLOR` off, `CLICOLOR_FORCE` on, `CLICOLOR=0` off, otherwise on when
/// `System.console()` exists (stdin and stdout are both terminals).
pub fn ansi_enabled(env: &dyn Fn(&str) -> Option<String>, console: bool) -> bool {
    if env("NO_COLOR").is_some() {
        return false;
    }
    if env("CLICOLOR_FORCE").is_some_and(|v| v != "0") {
        return true;
    }
    if env("CLICOLOR").as_deref() == Some("0") || env("ConEmuANSI").as_deref() == Some("OFF") {
        return false;
    }
    console
}

/// Java's `String.length()`.
fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

/// `CommandSpec.stripPrefix`: from the first Java identifier character on.
fn strip_prefix(name: &str) -> &str {
    match name.char_indices().find(|(_, c)| is_java_identifier_part(*c)) {
        Some((i, _)) => &name[i..],
        None => name,
    }
}

/// `Character.isJavaIdentifierPart` for the characters option names and arguments realistically hold: letters,
/// digits, `_`, `$`, and the ignorable control characters.
fn is_java_identifier_part(c: char) -> bool {
    c.is_alphanumeric()
        || c == '_'
        || c == '$'
        || matches!(c, '\u{0}'..='\u{8}' | '\u{e}'..='\u{1b}' | '\u{7f}'..='\u{9f}')
}

/// picocli's `CosineSimilarity.mostSimilar(pattern, candidates)`: bigram cosine similarity, best first. Equal scores
/// keep the later candidate only (a `TreeMap` keyed by score).
fn most_similar<'c>(pattern: &str, candidates: &[&'c str]) -> Vec<&'c str> {
    fn bigrams(s: &str) -> Vec<(Vec<u16>, i64)> {
        let units: Vec<u16> = s.encode_utf16().collect();
        let mut counts: Vec<(Vec<u16>, i64)> = Vec::new();
        for w in units.windows(2) {
            match counts.iter_mut().find(|(g, _)| g == w) {
                Some((_, c)) => *c += 1,
                None => counts.push((w.to_vec(), 1)),
            }
        }
        counts
    }
    fn dot(a: &[(Vec<u16>, i64)], b: &[(Vec<u16>, i64)]) -> f64 {
        let mut result = 0.0;
        for (gram, count) in a {
            let other = b.iter().find(|(g, _)| g == gram).map_or(0, |(_, c)| *c);
            result += (count * other) as f64;
        }
        result
    }
    let pattern = bigrams(&pattern.to_lowercase());
    let mut sorted: Vec<(f64, &'c str)> = Vec::new();
    for candidate in candidates {
        let m2 = bigrams(&candidate.to_lowercase());
        let score = dot(&pattern, &m2) / (dot(&pattern, &pattern) * dot(&m2, &m2)).sqrt();
        if score > 0.0 {
            match sorted.iter_mut().find(|(s, _)| *s == score) {
                Some(slot) => slot.1 = candidate,
                None => sorted.push((score, candidate)),
            }
        }
    }
    sorted.sort_by(|a, b| b.0.total_cmp(&a.0));
    sorted.into_iter().map(|(_, c)| c).collect()
}

/// `Integer.valueOf(String)`: an optional sign and decimal digits within `int` range.
pub fn java_parse_int(s: &str) -> Option<i32> {
    let digits = s.strip_prefix(['+', '-']).unwrap_or(s);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<i32>().ok()
}

/// `Long.decode(String)` succeeds: sign, then `0x`/`0X`/`#` hex, `0` octal or decimal digits, within `long` range.
fn java_long_decodes(s: &str) -> bool {
    let (negative, rest) = match s.as_bytes().first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    let (radix, digits) = if let Some(d) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
        (16, d)
    } else if let Some(d) = rest.strip_prefix('#') {
        (16, d)
    } else if rest.len() > 1 && rest.starts_with('0') {
        (8, &rest[1..])
    } else {
        (10, rest)
    };
    if digits.is_empty() || digits.starts_with(['-', '+']) {
        return false;
    }
    let text = if negative { format!("-{digits}") } else { digits.to_owned() };
    i64::from_str_radix(&text, radix).is_ok()
}

/// `Double.parseDouble(String)` succeeds (`FloatingDecimal.readJavaFormatString`): surrounding whitespace, a sign,
/// `NaN`, `Infinity`, decimal or hexadecimal significands with an exponent and an `f`/`d` suffix.
fn java_double_parses(s: &str) -> bool {
    let s = s.trim_matches(|c: char| c <= ' ');
    let body = s.strip_prefix(['+', '-']).unwrap_or(s);
    if body == "NaN" || body == "Infinity" {
        return true;
    }
    let body = body.strip_suffix(['f', 'F', 'd', 'D']).unwrap_or(body);
    if let Some(hex) = body.strip_prefix("0x").or_else(|| body.strip_prefix("0X")) {
        let Some((mantissa, exponent)) = hex.split_once(['p', 'P']) else { return false };
        let (int, frac) = mantissa.split_once('.').unwrap_or((mantissa, ""));
        let hexdigits = |t: &str| t.bytes().all(|b| b.is_ascii_hexdigit());
        return (!int.is_empty() || !frac.is_empty()) && hexdigits(int) && hexdigits(frac) && signed_digits(exponent);
    }
    let (mantissa, exponent) = match body.split_once(['e', 'E']) {
        Some((m, e)) => (m, Some(e)),
        None => (body, None),
    };
    let (int, frac) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let digits = |t: &str| t.bytes().all(|b| b.is_ascii_digit());
    (!int.is_empty() || !frac.is_empty()) && digits(int) && digits(frac) && exponent.is_none_or(signed_digits)
}

fn signed_digits(s: &str) -> bool {
    let d = s.strip_prefix(['+', '-']).unwrap_or(s);
    !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_do_not_resemble_options() {
        for n in ["-1", "+7", "0x1F", "-#ff", "010", "-1.5", "1e3", ".5", "-Infinity", "NaN", "1f", "0x1p3", " 2 "] {
            assert!(java_long_decodes(n) || java_double_parses(n), "{n}");
        }
        for n in ["-", "--1", "-x", "1e", "0x", "e3", "-.", "1.2.3", "--", "-0x"] {
            assert!(!(java_long_decodes(n) || java_double_parses(n)), "{n}");
        }
    }

    #[test]
    fn similarity_keeps_the_later_candidate_on_equal_scores() {
        assert_eq!(most_similar("crate", &["create", "update", "delete"]), ["create", "update", "delete"]);
        assert_eq!(most_similar("x", &["create"]), Vec::<&str>::new());
    }
}
