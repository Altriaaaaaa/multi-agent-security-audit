"""Centralized registry of sink functions, source patterns, and sanitization rules."""

from __future__ import annotations

SOURCES: dict[str, dict[str, list[str]]] = {
    "c": {
        "function_calls": [
            "gets", "scanf", "read", "recv", "recvfrom",
            "fgets", "getenv", "getcwd", "getwd",
            "readlink", "realpath",
        ],
        "variables": ["argv", "argc", "environ"],
        "patterns": ["stdin", "cin", "getchar"],
    },
    "python": {
        "function_calls": [
            "input", "getattr", "__import__",
            "eval", "exec",
        ],
        "credential_patterns": [
            "password", "passwd", "secret", "api_key", "api_secret",
            "token", "private_key", "access_key",
        ],
        "objects": [
            "request.args", "request.form", "request.json",
            "request.cookies", "request.headers", "request.files",
            "request.data", "request.values",
            "os.environ", "sys.argv",
        ],
        "patterns": [
            ".read()", ".readlines()", "socket.recv",
            "urlopen(", "requests.get(", "requests.post(",
        ],
    },
    "java": {
        "function_calls": [],
        "objects": [
            "request.getParameter", "request.getQueryString",
            "request.getHeader", "request.getCookies",
            "request.getInputStream", "request.getReader",
            "request.getParameterValues", "request.getParameterMap",
            "System.getenv", "System.getProperty",
        ],
        "patterns": [
            "@RequestParam", "@PathVariable", "@RequestBody",
            "@RequestHeader", "@CookieValue",
        ],
    },
}

SINKS: dict[str, dict[str, list[str]]] = {
    "c": {
        "buffer_overflow": [
            "strcpy", "strcat", "sprintf", "memcpy", "gets",
            "scanf", "wcscpy", "wcscat", "swprintf",
            "_mbscpy", "_mbscat", "lstrcpy", "lstrcat",
            "bcopy", "memmove",
            "strdup", "strndup",
        ],
        "command_injection": [
            "system", "popen", "execve", "execl", "execvp",
            "execle", "execlp", "execvpe", "CreateProcess",
            "_exec", "_spawn", "_system", "_popen",
            "ShellExecute", "ShellExecuteEx",
        ],
        "format_string": [
            "printf", "sprintf", "syslog",
            "vsprintf", "vprintf", "fprintf",
            "snprintf", "dprintf", "vdprintf",
        ],
        "memory_corruption": [
            "memmove", "free", "realloc", "alloca",
            "memset", "memcmp", "_malloca", "_freea",
        ],
        "path_traversal": [
            "fopen", "open", "stat", "access",
            "chmod", "chown", "realpath",
            "opendir", "readlink", "unlink",
            "rename", "remove", "mkdir", "rmdir",
            "creat", "openat", "fopen_s",
        ],
        "integer_overflow": [
            "malloc", "calloc", "realloc", "alloca",
        ],
        "race_condition": [
            "access", "stat", "fopen", "open",
        ],
    },
    "python": {
        "command_injection": [
            "os.system", "os.popen", "subprocess.call",
            "subprocess.Popen", "subprocess.run",
            "subprocess.check_output", "subprocess.check_call",
            "os.execv", "os.execve", "os.execl", "os.execle",
            "os.spawnl", "os.spawnv", "os.spawnlp",
            "asyncio.create_subprocess_shell",
        ],
        "code_injection": [
            "eval", "exec", "compile", "__import__",
            "importlib.import_module",
        ],
        "deserialization": [
            "pickle.loads", "pickle.load", "pickle.Unpickler",
            "yaml.load", "yaml.unsafe_load",
            "marshal.loads", "dill.loads",
            "jsonpickle.decode", "torch.load",
        ],
        "sql_injection": [
            "cursor.execute", "connection.execute",
            ".raw(", "RawSQL(",
        ],
        "path_traversal": [
            "os.remove", "os.rename", "os.mkdir",
            "shutil.copy", "shutil.move", "shutil.rmtree",
            "tarfile.extractall", "zipfile.extractall",
            "open(",
        ],
        "ssrf": [
            "requests.get", "requests.post", "requests.put",
            "requests.delete", "requests.patch", "requests.head",
            "urllib.request.urlopen", "urllib.request.urlretrieve",
            "httpx.get", "httpx.post", "httpx.request",
            "aiohttp.ClientSession",
        ],
        "xss": [
            "render_template_string", "Markup(",
            "html.concat", "Response(",
        ],
        "credential_hardcoding": [
            "mysql_connect", "pymysql.connect", "psycopg2.connect",
            "sqlite3.connect", "pyodbc.connect", "cx_Oracle.connect",
            "connect(", "authenticate(", "login(",
        ],
    },
    "java": {
        "sql_injection": [
            "Statement.executeQuery", "Statement.execute",
            "Statement.executeUpdate", "Statement.addBatch",
            "createStatement", "prepareStatement(",
        ],
        "command_injection": [
            "Runtime.exec", "Runtime.getRuntime().exec",
            "ProcessBuilder(", "ProcessBuilder.start",
        ],
        "xss": [
            "response.getWriter().write", "response.getWriter().print",
            "response.getWriter().println",
            "out.println(", "out.print(",
        ],
        "deserialization": [
            "ObjectInputStream.readObject", "readObject(",
            "XMLDecoder.readObject", "XStream.fromXML",
            "ObjectInputStream(", "readUnshared",
        ],
        "path_traversal": [
            "FileInputStream(", "FileOutputStream(", "FileReader(",
            "FileWriter(", "File(", "Paths.get(",
            "new FileInputStream", "new FileReader",
        ],
        "xxe": [
            "DocumentBuilder.parse", "SAXParser.parse",
            "XMLReader.parse", "SAXReader.read",
            "DocumentBuilderFactory.newInstance",
            "SAXParserFactory.newInstance",
            "XMLInputFactory.createXMLStreamReader",
        ],
        "ssrf": [
            "URL.openConnection", "URL.openStream",
            "HttpURLConnection", "HttpClient.execute",
            "RestTemplate.getForObject", "RestTemplate.postForObject",
            "WebClient.create",
        ],
    },
}

SANITIZATION_PATTERNS: dict[str, list[tuple[str, str]]] = {
    "c": [
        (r"if\s*\(.*(?:str)?len\s*\([^)]*\).*?[<>=!]+\s*(?:sizeof|MAX|SIZE|BUFSIZ|LIMIT|BUFFER|LEN)(?![a-zA-Z])", "length_check"),
        (r"if\s*\([^)]*?[<>=!]+\s*(?:\d+|sizeof|MAX|SIZE|BUFSIZ|LIMIT|BUFFER|LEN)(?![a-zA-Z])", "size_guard"),
        (r"if\s*\([^)]*?\b(?:len|size|count|length|n)\b\s*[<>=!]+\s*\d+\s*\)", "numeric_bound"),
        (r"if\s*\(.*\bsizeof\s*\(?[^)]*\)?\s*[<>=!]", "sizeof_bound"),
        (r"snprintf\s*\(", "safe_snprintf"),
        (r"strncpy\s*\(", "safe_strncpy"),
        (r"strncat\s*\(", "safe_strncat"),
        (r"fgets\s*\([^,]+,\s*(?:MAX|SIZE|sizeof|BUFSIZ|LIMIT)", "safe_fgets"),
        (r"if\s*\([^)]*\bNULL\b[^)]*\)", "null_check"),
        (r"if\s*\([^)]*\bptr\s*!=\s*NULL", "null_check_ptr"),
        (r"scanf\s*\(\s*\"\%\d+s", "scanf_bounded"),
        (r"printf\s*\(\s*\"", "printf_format_literal"),
        (r"if\s*\([^)]*\bNULL\b[^)]*\)\s*\{[^}]*free\s*\(|free\s*\([^)]*\)\s*;\s*\S+\s*=\s*NULL", "safe_free"),
        (r"strchr\s*\([^)]*\)\s*!=\s*NULL", "strchr_null_check"),
        (r"memcpy\s*\([^,]+,\s*[^,]+,\s*sizeof\s*\(", "memcpy_sizeof"),
        (r"strncat\s*\([^,]+,\s*[^,]+,\s*sizeof", "strncat_bounded"),
        (r"snprintf\s*\([^,]+,\s*sizeof", "snprintf_bounded"),
        (r"strtok\s*\([^)]*\).*?\bNULL\b", "token_null_guard"),
        (r"if\s*\(\s*!\s*\w+\s*\)\s*return\s+(?:NULL|0|false)", "ptr_null_guard_early_return"),
        (r"if\s*\(.*[<>=!]+\s*sizeof\s*\(?[^)]*\)?", "sizeof_bound_reverse"),
    ],
    "python": [
        (r"\.strip\(\)|\.lstrip\(\)|\.rstrip\(\)", "strip"),
        (r"re\.(?:sub|escape|match|search|fullmatch)\(", "regex_sanitize"),
        (r"html\.escape\(|markupsafe\.escape\(|cgi\.escape\(", "html_escape"),
        (r"\bint\s*\(|\bfloat\s*\(|\bstr\s*\(|\bbool\s*\(|\blist\s*\(|\bdict\s*\(", "type_cast"),
        (r"shlex\.quote\(|pipes\.quote\(|escape\(.*\)", "shell_escape"),
        (r"cursor\.execute\([^,]+,\s*\(|execute\([^,]+,\s*\[", "parameterized_query"),
        (r"os\.path\.(?:basename|abspath|realpath|normpath|dirname)\(", "path_normalize"),
        (r"yaml\.safe_load\(|json\.loads\(|ast\.literal_eval\(|ast\.parse\(|ast\.walk\(", "safe_parse"),
        (r"ast\.walk\(.*\).*allowed|allowed.*ast\.walk", "safe_eval_ast_whitelist"),
        (r"subprocess\.(?:call|Popen|run)\(\[", "subprocess_list_args"),
        (r"__builtins__\s*=|safe_builtins|safe_globals", "exec_sandbox"),
        (r"if\s+\w+\s+(?:not\s+)?in\s+(?:[\[({]|\w+)", "allowlist_check"),
        (r"[\[{]\s*\"[^\"]+\"(?:\s*,\s*(?:\"[^\"]+\"|\w+))*\s*[\]}]", "command_allowlist"),
        (r"json\.load\(|yaml\.safe_load\(|csv\.reader\(", "safe_read"),
        (r"os\.(?:environ|getenv)\.get\(|os\.environ\[|getenv\(", "env_var_credential"),
    ],
    "java": [
        (r"PreparedStatement", "prepared_statement"),
        (r"\.escapeHtml\(|\.escapeXml\(|StringEscapeUtils\.", "output_encoding"),
        (r"Pattern\.matches\(|\.matches\(.*regex", "input_validation"),
        (r"File\.createTempFile\(|Paths\.get\([^)]*\)\.normalize\(\)", "path_safe"),
        (r"!= null\s*&&|null\s*==", "null_check"),
        (r"try\s*\{|catch\s*\(.*Exception", "exception_handling"),
    ],
}

SINK_RISK_LEVELS: dict[str, str] = {
    "code_injection": "high",
    "command_injection": "high",
    "deserialization": "high",
    "sql_injection": "high",
    "xxe": "high",
    "buffer_overflow": "high",
    "format_string": "medium",
    "ssrf": "medium",
    "xss": "medium",
    "path_traversal": "medium",
    "memory_corruption": "medium",
    "integer_overflow": "medium",
    "race_condition": "medium",
    "credential_hardcoding": "high",
}


def get_risk_level(sink_category: str) -> str:
    """Return the risk level for a given sink category."""
    return SINK_RISK_LEVELS.get(sink_category, "medium")
