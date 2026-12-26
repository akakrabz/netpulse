//! What does an interpreter run? `python3 sync.py` should show up as sync.py.
//!
//! Command lines also hold program text, passwords and tokens. So only two things
//! are ever taken from one: the name of a module, and a file that really exists.

/// How an interpreter reads its options.
#[derive(Default)]
struct Options {
    /// Letters after which program text follows, or arguments without a file.
    text: &'static str,
    /// Letters with a value: the rest of the word, or else the next word.
    value: &'static str,
    /// Letters that may have a value, but only in the same word.
    glued: &'static str,
    /// Letters after which a module or a file is named.
    module: &'static str,
    file: &'static str,
    /// The same as whole words, after two dashes.
    text_words: &'static [&'static str],
    value_words: &'static [&'static str],
    file_words: &'static [&'static str],
    /// Commands that come before the file.
    commands: &'static [&'static str],
    /// Commands that run something else.
    others: &'static [&'static str],
    /// The values of several letters in one word follow as words of their own.
    values_apart: bool,
}

fn options(kind: &str) -> Options {
    let none = Options::default();
    match kind {
        "python" | "pypy" => Options {
            text: "c",
            value: "WXQ",
            module: "m",
            value_words: &["check-hash-based-pycs"],
            ..none
        },
        "node" | "nodejs" => Options {
            text: "ep",
            value: "rC",
            text_words: &["eval", "print", "run"],
            value_words: &[
                "require",
                "import",
                "loader",
                "experimental-loader",
                "conditions",
                "env-file",
                "env-file-if-exists",
                "input-type",
                "title",
                "icu-data-dir",
                "openssl-config",
                "diagnostic-dir",
                "redirect-warnings",
                "trace-event-categories",
                "trace-event-file-pattern",
                "cpu-prof-dir",
                "cpu-prof-name",
                "heap-prof-dir",
                "heap-prof-name",
                "report-dir",
                "report-directory",
                "report-filename",
                "report-signal",
                "dns-result-order",
                "unhandled-rejections",
                "tls-cipher-list",
                "tls-keylog",
                "watch-path",
                "localstorage-file",
                "disable-warning",
                "allow-fs-read",
                "allow-fs-write",
                "experimental-config-file",
                "test-reporter",
                "test-reporter-destination",
                "test-name-pattern",
                "max-http-header-size",
            ],
            ..none
        },
        "bun" => Options {
            text: "ep",
            value: "rcdl",
            text_words: &["eval", "print"],
            value_words: &[
                "preload",
                "require",
                "import",
                "cwd",
                "config",
                "env-file",
                "define",
                "loader",
                "tsconfig-override",
                "port",
                "filter",
                "conditions",
            ],
            commands: &["run"],
            ..none
        },
        "deno" => Options {
            value: "cL",
            value_words: &[
                "config",
                "import-map",
                "log-level",
                "location",
                "seed",
                "cert",
                "port",
                "host",
            ],
            commands: &["run", "serve"],
            others: &["eval", "repl", "task"],
            ..none
        },
        "ruby" => Options {
            text: "e",
            value: "rICE",
            glued: "FiKTWx",
            ..none
        },
        "perl" => Options {
            text: "eE",
            value: "I",
            glued: "MmFiDVxdC",
            ..none
        },
        "php" => Options {
            text: "rBRE",
            value: "cdzSt",
            file: "fF",
            text_words: &["run", "process-code", "process-begin", "process-end"],
            value_words: &["php-ini", "define", "zend-extension", "server", "docroot"],
            file_words: &["file", "process-file"],
            ..none
        },
        "lua" => Options {
            text: "e",
            value: "l",
            ..none
        },
        // With -s the script comes from a pipe, and only its arguments are here.
        "sh" | "bash" | "dash" | "zsh" => Options {
            text: "cs",
            value: "oO",
            value_words: &["rcfile", "init-file", "emulate"],
            values_apart: true,
            ..none
        },
        "fish" => Options {
            text: "cC",
            value: "dofp",
            text_words: &["command", "init-command"],
            value_words: &[
                "debug",
                "debug-output",
                "features",
                "profile",
                "profile-startup",
            ],
            ..none
        },
        "electron" => Options {
            value: "r",
            value_words: &["require"],
            ..none
        },
        "dotnet" => Options {
            value_words: &[
                "additionalprobingpath",
                "additional-deps",
                "depsfile",
                "runtimeconfig",
                "fx-version",
                "roll-forward",
            ],
            commands: &["exec"],
            ..none
        },
        "mono" => Options {
            glued: "OV",
            value_words: &["config"],
            ..none
        },
        "gjs" => Options {
            text: "c",
            value: "IC",
            text_words: &["command"],
            value_words: &["include-path", "coverage-prefix", "coverage-output"],
            ..none
        },
        _ => none,
    }
}

#[derive(Debug, PartialEq)]
enum Runs<'a> {
    Module(&'a str),
    File(&'a str),
}

/// Reads the arguments up to what is run. `None` if that is text, or unclear.
fn read<'a>(kind: &str, mut args: impl Iterator<Item = &'a str>) -> Option<Runs<'a>> {
    if kind == "java" {
        return read_java(args);
    }
    let o = options(kind);
    'words: loop {
        let a = args.next()?;
        if a == "--" {
            return args.next().map(Runs::File);
        }
        if let Some(word) = a.strip_prefix("--") {
            let (name, value) = match word.split_once('=') {
                Some((n, v)) => (n, Some(v)),
                None => (word, None),
            };
            if o.text_words.contains(&name) {
                return None;
            }
            if o.file_words.contains(&name) {
                return value.or_else(|| args.next()).map(Runs::File);
            }
            if o.value_words.contains(&name) && value.is_none() {
                args.next()?;
            }
            continue;
        }
        let letters = a
            .strip_prefix('-')
            .or_else(|| a.strip_prefix('+').filter(|_| o.values_apart));
        let Some(letters) = letters else {
            if o.commands.contains(&a) {
                continue;
            }
            return (!o.others.contains(&a)).then_some(Runs::File(a));
        };
        if letters.is_empty() {
            return None; // from standard input
        }
        for (i, c) in letters.char_indices() {
            let rest = &letters[i + c.len_utf8()..];
            let mut value = || Some(rest).filter(|r| !r.is_empty()).or_else(|| args.next());
            if o.text.contains(c) {
                return None;
            }
            if o.module.contains(c) {
                return value().map(Runs::Module);
            }
            if o.file.contains(c) {
                return value().map(Runs::File);
            }
            if o.value.contains(c) {
                if o.values_apart {
                    args.next()?;
                    continue;
                }
                value()?;
                continue 'words;
            }
            if o.glued.contains(c) || c == '=' {
                continue 'words;
            }
        }
    }
}

fn read_java<'a>(mut args: impl Iterator<Item = &'a str>) -> Option<Runs<'a>> {
    loop {
        match args.next()? {
            "-jar" => return args.next().map(Runs::File),
            "-m" | "--module" => return args.next().map(Runs::Module),
            "-p"
            | "-cp"
            | "-classpath"
            | "--class-path"
            | "--module-path"
            | "--add-modules"
            | "--add-opens"
            | "--add-exports"
            | "--add-reads"
            | "--limit-modules"
            | "--upgrade-module-path"
            | "--patch-module"
            | "--source"
            | "-d"
            | "--describe-module"
            | "--enable-native-access" => {
                args.next()?;
            }
            a if a.starts_with(['-', '@']) => {}
            a if a.ends_with(".java") => return Some(Runs::File(a)),
            // A class, such as net.minecraft.client.main.Main.
            a => return Some(Runs::Module(a)),
        }
    }
}

/// Modules and classes have plain names. Anything else is no name.
fn is_module(name: &str) -> bool {
    let plain = |c: char| c.is_alphanumeric() || matches!(c, '.' | '_' | '-' | '$' | '/');
    name.len() <= 200
        && name.starts_with(|c: char| c.is_alphabetic() || c == '_')
        && name.chars().all(plain)
}

/// Not text that happens to stand where a file belongs.
fn may_be_file(name: &str) -> bool {
    let quoted = name.contains(['"', '\'', '`']) && name.contains(char::is_whitespace);
    !name.is_empty()
        && name.len() <= 1024
        && !quoted
        && !name.contains(|c: char| c == ';' || c.is_control())
}

/// Programs that run other programs, without their version.
pub fn interpreter(name: &str) -> Option<&str> {
    let kind = name.trim_end_matches(|c: char| c.is_ascii_digit() || matches!(c, '.' | '-'));
    const ALL: [&str; 20] = [
        "python", "pypy", "node", "nodejs", "bun", "deno", "ruby", "perl", "php", "lua", "sh",
        "bash", "dash", "zsh", "fish", "java", "electron", "dotnet", "mono", "gjs",
    ];
    ALL.contains(&kind).then_some(kind)
}

pub fn base(path: &str) -> &str {
    path.trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or(path)
}

/// Directories and files that are called the same everywhere.
fn says_nothing(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name);
    matches!(
        stem,
        "main"
            | "__main__"
            | "app"
            | "index"
            | "server"
            | "run"
            | "start"
            | "cli"
            | "manage"
            | "bin"
            | "dist"
            | "lib"
            | "src"
            | "build"
            | "out"
            | "resources"
            | ""
            | "current"
    )
}

/// The name of the closest directory that says something.
fn directory(path: &str) -> Option<&str> {
    path.trim_end_matches('/')
        .split('/')
        .rev()
        .skip(1)
        .find(|d| !says_nothing(d) && *d != "..")
}

/// What this interpreter runs: the name to show, and the file if it is one.
/// `exists` says whether there is such a file where the process lives.
pub fn script(
    kind: &str,
    args: &[String],
    cwd: Option<&str>,
    exists: impl Fn(&str) -> bool,
) -> Option<(String, Option<String>)> {
    let file = match read(kind, args.iter().skip(1).map(String::as_str))? {
        Runs::Module(name) => return is_module(name).then(|| (name.into(), None)),
        Runs::File(file) => file,
    };
    if !may_be_file(file) {
        return None;
    }
    let full = match file.strip_prefix("./").unwrap_or(file) {
        file if file.starts_with('/') => file.to_string(),
        file => format!("{}/{file}", cwd?.trim_end_matches('/')),
    };
    let own = base(&full);
    // A hidden file is a setting, not a script.
    if own.starts_with('.') && own != "." || !exists(&full) {
        return None;
    }
    let name = match directory(&full) {
        // Electron apps are known by their directory.
        Some(dir) if kind == "electron" && (own.contains('.') || says_nothing(own)) => dir.into(),
        Some(dir) if says_nothing(own) => format!("{dir}/{own}"),
        _ => own.to_string(),
    };
    Some((name, Some(full)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `line`: words between bars. All files exist, except those with "no" in them.
    fn run(line: &str) -> Option<(String, Option<String>)> {
        let args: Vec<String> = line.split('|').map(String::from).collect();
        let kind = interpreter(base(&args[0])).expect("an interpreter");
        script(kind, &args, Some("/home/me/weather"), |f| !f.contains("no"))
    }

    fn name(line: &str) -> Option<String> {
        run(line).map(|r| r.0)
    }

    #[test]
    fn program_text_is_never_a_name() {
        for line in [
            "python3|-c|import x",
            "python3|-uc|import os; key='s3cret'",
            "python3|-Ic|/etc/passwd",
            "python3|-cimport x",
            "python3|-u|-X|dev|-c|x",
            "python3|-|arg",
            "python3",
            "bash|-c|echo",
            "bash|-lc|PASS=abc; curl x",
            "bash|-ec|/bin/true",
            "bash|-o|pipefail|-c|x",
            "bash|-oc|pipefail|/bin/true",
            "bash|-co|pipefail|/bin/true",
            "bash|+x|-c|/bin/true",
            "bash|-s|--|t0ken",
            "bash|-s|t0ken",
            "sh|-xec|/bin/true",
            "zsh|-ic|/bin/true",
            "fish|--command=ls",
            "fish|-C|x|-c|y",
            "php|-r|echo 1;",
            "php|-nr|/bin/true",
            "php|-d|a=b|-r|x",
            "php|--run|x",
            "node|-e|x",
            "node|-pe|/bin/true",
            "node|-p|1",
            "node|--eval|x",
            "node|--print=x",
            "node|--input-type|module|-e|x",
            "bun|-e|x",
            "perl|-ne|/bin/true",
            "perl|-lane|x",
            "perl|-0777pe|x",
            "perl|-pi|-e|x",
            "perl|-E|x",
            "ruby|-ne|/bin/true",
            "ruby|-rjson|-e|x",
            "lua|-e|x",
            "gjs|-c|x",
            "deno|eval|no such file",
            // Looks like none, or is not there.
            "python3|print('a b')",
            "python3|a;b",
            "python3|a\nb",
            "python3|nosuch.py",
            "node|.env",
            "python3|-m|a b",
            "java|a b",
            "java|x=y",
        ] {
            assert_eq!(run(line), None, "{line}");
        }
    }

    #[test]
    fn values_of_options_are_not_the_script() {
        for (line, file) in [
            ("node|--env-file|.env|bot.js", "bot.js"),
            ("node|--env-file=.env|bot.js", "bot.js"),
            ("node|-r|./x.js|--import|y.js|bot.js|--token|abc", "bot.js"),
            ("node|--max-old-space-size=4096|bot.js", "bot.js"),
            ("node|--|bot.js", "bot.js"),
            ("python3|-W|ignore|-Xdev|sync.py|-c|x", "sync.py"),
            ("python3|-Wignore::DeprecationWarning|sync.py", "sync.py"),
            (
                "bash|--rcfile|x|-e|-o|pipefail|backup.sh|secret",
                "backup.sh",
            ),
            ("bash|-eo|pipefail|backup.sh", "backup.sh"),
            ("php|-d|a=b|-dc=d|artisan|serve", "artisan"),
            ("php|-f|job.php", "job.php"),
            ("php|--file=job.php", "job.php"),
            ("perl|-MFoo|-I|lib|-w|job.pl", "job.pl"),
            ("ruby|-Ilib|-W0|job.rb", "job.rb"),
            ("deno|run|-A|--config|x.json|job.ts", "job.ts"),
            ("bun|run|--cwd|/srv|job.ts", "job.ts"),
            ("dotnet|exec|--depsfile|x|Job.dll", "Job.dll"),
            ("gjs|-m|job.js", "job.js"),
        ] {
            assert_eq!(name(line).as_deref(), Some(file), "{line}");
        }
    }

    #[test]
    fn scripts_and_modules_have_a_name() {
        for (line, shown, path) in [
            (
                "python3|/usr/bin/yt-dlp|url",
                "yt-dlp",
                Some("/usr/bin/yt-dlp"),
            ),
            (
                "python3|main.py",
                "weather/main.py",
                Some("/home/me/weather/main.py"),
            ),
            (
                "python3|My File.py",
                "My File.py",
                Some("/home/me/weather/My File.py"),
            ),
            ("python3|-m|http.server|80", "http.server", None),
            ("python3|-mhttp.server", "http.server", None),
            (
                "node|/srv/bot/dist/index.js",
                "bot/index.js",
                Some("/srv/bot/dist/index.js"),
            ),
            (
                "java|-Xmx4G|-cp|a.jar|net.minecraft.client.main.Main|--x",
                "net.minecraft.client.main.Main",
                None,
            ),
            (
                "java|--add-opens|java.base/java.util=ALL|-jar|/opt/mc/paper.jar",
                "paper.jar",
                Some("/opt/mc/paper.jar"),
            ),
            (
                "electron37|--no-sandbox|/usr/lib/obsidian/app.asar",
                "obsidian",
                Some("/usr/lib/obsidian/app.asar"),
            ),
        ] {
            assert_eq!(
                run(line),
                Some((shown.into(), path.map(String::from))),
                "{line}"
            );
        }
        assert_eq!(interpreter("electron37"), Some("electron"));
        assert_eq!(interpreter("firefox"), None);
        // Without its directory nobody can tell whether a file is there.
        let args = ["python3".to_string(), "a.py".to_string()];
        assert_eq!(script("python", &args, None, |_| true), None);
    }
}
