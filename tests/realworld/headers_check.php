<?php
// Cross-check for groundtruth.py: applies WordPress's get_file_data() regex
// and _cleanup_header_comment() (copied from wp-includes/functions.php,
// WordPress 7.2) to the files named on stdin, one path per line, and prints
// JSON {path: {header: value}}. It reads the files as text only; it never
// includes, requires or evaluates any of them.
$headers = array('Plugin Name', 'Theme Name', 'Version', 'Requires at least', 'Requires PHP', 'Template', 'Update URI');
$out = array();
while (($line = fgets(STDIN)) !== false) {
    $path = rtrim($line, "\n");
    if ($path === '') continue;
    $data = @file_get_contents($path, false, null, 0, 8192);
    if ($data === false) $data = '';
    $data = str_replace("\r", "\n", $data);
    $row = array();
    foreach ($headers as $h) {
        if (preg_match('/^(?:[ \t]*<\?(?:php)?)?[ \t\/*#@]*' . preg_quote($h, '/') . ':(.*)$/mi', $data, $m) && $m[1]) {
            $row[$h] = trim(preg_replace('/\s*(?:\*\/|\?>).*/', '', $m[1]));
        } else {
            $row[$h] = '';
        }
    }
    $out[$path] = $row;
}
echo json_encode($out, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
