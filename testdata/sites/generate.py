#!/usr/bin/env python3
"""Generate the synthetic FleetRune fixture trees. Usage: python3 generate.py <testdata/sites>"""
import os
import shutil
import sys

ROOT = sys.argv[1]
CANARY = "FLEETRUNE_CANARY_SECRET_DO_NOT_LEAK"

if os.path.isdir(ROOT):
    for name in ["standard", "bedrock", "subdir", "ambiguous", "not-wordpress", "hostile"]:
        shutil.rmtree(os.path.join(ROOT, name), ignore_errors=True)


def w(site, rel, data):
    path = os.path.join(ROOT, site, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if isinstance(data, str):
        data = data.encode("utf-8")
    with open(path, "wb") as f:
        f.write(data)


def version_php(v, db=58975):
    return f"""<?php
/**
 * WordPress Version
 *
 * Contains version information for the current WordPress release.
 *
 * Synthetic fixture written for FleetRune tests; not copied from WordPress.
 *
 * @package WordPress
 * @since 1.2.0
 */

/**
 * The WordPress version string.
 *
 * Holds the current version number for WordPress core. Used to bust caches
 * and to enable development mode for scripts when running from the /src directory.
 *
 * @global string $wp_version
 */
$wp_version = '{v}';

/**
 * Holds the WordPress DB revision, increments when changes are made to the WordPress DB schema.
 *
 * @global int $wp_db_version
 */
$wp_db_version = {db};

/**
 * Holds the TinyMCE version.
 *
 * @global string $tinymce_version
 */
$tinymce_version = '49110-20201110';

/**
 * Holds the required PHP version.
 *
 * @global string $required_php_version
 */
$required_php_version = '7.2.24';

/**
 * Holds the required MySQL version.
 *
 * @global string $required_mysql_version
 */
$required_mysql_version = '5.5.5';
"""


def plugin(name, version=None, extra=None, body="", desc="Synthetic fixture plugin."):
    lines = ["<?php", "/**", f" * Plugin Name: {name}", f" * Description: {desc}"]
    if version is not None:
        lines.append(f" * Version: {version}")
    for k, v in (extra or {}).items():
        lines.append(f" * {k}: {v}")
    lines += [" * Author: FleetRune Fixtures", " * License: GPL-2.0-or-later", " */", "", "defined( 'ABSPATH' ) || exit;", ""]
    return "\n".join(lines) + body + "\n"


def theme(name, version=None, extra=None):
    lines = ["/*", f"Theme Name: {name}", "Author: FleetRune Fixtures", "Description: Synthetic fixture theme."]
    if version is not None:
        lines.append(f"Version: {version}")
    for k, v in (extra or {}).items():
        lines.append(f"{k}: {v}")
    lines += ["License: GPL-2.0-or-later", "*/", "", "body { margin: 0; }", ""]
    return "\n".join(lines)


SILENCE = "<?php\n// Silence is golden.\n"
WP_CONFIG = f"""<?php
// Decoy secrets. The scanner must never open this file.
define( 'DB_NAME', 'fixture' );
define( 'DB_USER', 'fixture' );
define( 'DB_PASSWORD', '{CANARY}' );
define( 'AUTH_KEY', '{CANARY}' );
$table_prefix = 'wp_';
require_once ABSPATH . 'wp-settings.php';
"""
DOTENV = f"DB_PASSWORD={CANARY}\nAUTH_KEY={CANARY}\nWP_HOME=https://fixture.invalid\n"
FRONT = "<?php\ndefine( 'WP_USE_THEMES', true );\nrequire __DIR__ . '/wp-blog-header.php';\n"


def core(site, prefix, v):
    p = prefix + "/" if prefix else ""
    w(site, p + "wp-includes/version.php", version_php(v))
    w(site, p + "wp-includes/load.php", "<?php\n// Fixture stub.\n")
    w(site, p + "wp-admin/index.php", "<?php\n// Fixture stub.\n")
    w(site, p + "wp-blog-header.php", "<?php\n// Fixture stub.\n")


# ---------------------------------------------------------------- standard
S = "standard"
core(S, "", "6.7.1")
w(S, "index.php", FRONT)
w(S, "wp-config.php", WP_CONFIG)
w(S, ".env", DOTENV)
w(S, "wp-content/index.php", SILENCE)
w(S, "wp-content/debug.log", f"PHP Notice: leaked {CANARY}\n")
w(S, "wp-content/plugins/index.php", SILENCE)
w(S, "wp-content/plugins/hello.php", plugin("Hello Dolly", "1.7.2", body="function hello_dolly() {}"))
w(S, "wp-content/plugins/akismet/akismet.php", plugin("Akismet Anti-spam: Spam Protection", "5.3.5", {"Requires at least": "5.8", "Requires PHP": "5.6.20"}))
w(S, "wp-content/plugins/akismet/class.akismet.php", "<?php\nclass Akismet {}\n")
w(S, "wp-content/plugins/akismet/readme.txt", "=== Akismet ===\nStable tag: 5.3.5\n")
w(S, "wp-content/plugins/woocommerce/woocommerce.php", plugin("WooCommerce", "9.4.2", {"Requires at least": "6.5", "Requires PHP": "7.4"}))
w(S, "wp-content/plugins/woocommerce/includes/class-wc-deep.php", plugin("Deep Decoy (too deep, not a plugin)", "0.0.1"))
w(S, "wp-content/plugins/agency-tools/agency-tools.php", plugin("Agency Tools", "2.0.0"))
w(S, "wp-content/plugins/agency-tools/agency-tools-cli.php", plugin("Agency Tools CLI", "2.0.0", {"Requires PHP": "8.1"}))
w(S, "wp-content/plugins/agency-tools/uninstall.php", "<?php\n// No header: not a plugin entry.\n")
w(S, "wp-content/plugins/acme-premium/acme-premium.php", plugin("Acme Premium", "3.1.0", {"Update URI": "https://updates.acme.invalid/acme-premium?license=FIXTURE"}))
w(S, "wp-content/plugins/contact-form-7/wp-contact-form-7.php", plugin("Contact Form 7", "6.0.1", {"Update URI": "https://wordpress.org/plugins/contact-form-7/", "Requires at least": "6.6", "Requires PHP": "7.4"}))
w(S, "wp-content/mu-plugins/agency-loader.php", plugin("Agency MU Loader", "1.0.0"))
w(S, "wp-content/mu-plugins/cache-control.php", "<?php\nadd_filter( 'nocache_headers', '__return_empty_array' );\n")
w(S, "wp-content/mu-plugins/index.php", "<?php // Silence is golden.")
w(S, "wp-content/themes/index.php", SILENCE)
w(S, "wp-content/themes/twentytwentyfive/style.css", theme("Twenty Twenty-Five", "1.0", {"Requires at least": "6.7", "Requires PHP": "7.2"}))
w(S, "wp-content/themes/twentytwentyfive/functions.php", "<?php\n// Fixture.\n")
w(S, "wp-content/themes/agency-base/style.css", theme("Agency Base", "4.2.0"))
w(S, "wp-content/themes/agency-child/style.css", theme("Agency Child", "1.3.0", {"Template": "agency-base"}))
w(S, "wp-content/themes/agency-child/functions.php", "<?php\n// Fixture.\n")
w(S, "wp-content/uploads/2026/12/notes.txt", f"{CANARY}\n")

# ---------------------------------------------------------------- bedrock
B = "bedrock"
core(B, "web/wp", "6.6.2")
w(B, ".env", DOTENV)
w(B, "composer.json", '{\n  "name": "acme/site",\n  "type": "project",\n  "repositories": [{"type": "composer", "url": "https://wpackagist.org"}]\n}\n')
w(B, "auth.json", '{"http-basic": {"repo.example.invalid": {"username": "x", "password": "' + CANARY + '"}}}\n')
w(B, "config/application.php", "<?php\n// Reads .env at run time. Never opened by the scanner.\n")
w(B, "web/index.php", "<?php\nrequire __DIR__ . '/wp/wp-blog-header.php';\n")
w(B, "web/wp-config.php", "<?php\nrequire_once dirname(__DIR__) . '/vendor/autoload.php';\n")
# Core package shipped its own wp-content; Bedrock does not use it.
w(B, "web/wp/wp-content/plugins/hello.php", plugin("Hello Dolly (core copy, unused)", "1.7.2"))
w(B, "web/wp/wp-content/themes/twentytwentyfour/style.css", theme("Twenty Twenty-Four (core copy, unused)", "1.2"))
w(B, "web/app/plugins/.gitkeep", "")
w(B, "web/app/plugins/akismet/akismet.php", plugin("Akismet Anti-spam: Spam Protection", "5.3.5", {"Requires at least": "5.8", "Requires PHP": "5.6.20"}))
w(B, "web/app/plugins/wordpress-seo/wp-seo.php", plugin("Yoast SEO", "23.9", {"Requires at least": "6.5", "Requires PHP": "7.2.5"}))
w(B, "web/app/plugins/wordpress-seo/wp-seo-main.php", "<?php\n// No header.\n")
w(B, "web/app/plugins/query-monitor/query-monitor.php", plugin("Query Monitor", "3.17.0", {"Requires at least": "6.1", "Requires PHP": "7.4"}))
w(B, "web/app/mu-plugins/bedrock-autoloader.php", plugin("Bedrock Autoloader", "1.0.4"))
w(B, "web/app/mu-plugins/disallow-indexing.php", plugin("Disallow Indexing", "2.0.0"))
w(B, "web/app/mu-plugins/register-theme-directory.php", "<?php\nif ( ! defined( 'WP_DEFAULT_THEME' ) ) { register_theme_directory( ABSPATH . 'wp-content/themes' ); }\n")
w(B, "web/app/themes/agency-theme/style.css", theme("Agency Theme", "2.1.0", {"Requires PHP": "8.1"}))
w(B, "web/app/themes/agency-theme/functions.php", "<?php\n// Fixture.\n")
w(B, "web/app/uploads/.gitkeep", "")
w(B, "vendor/autoload.php", f"<?php\n// {CANARY}\n")
LOCK_MARK = "FLEETRUNE_CANARY_LOCKFILE_FIELD"
w(B, "composer.lock", """{
    "_readme": [
        "This file locks the dependencies of your project to a known state",
        "Synthetic fixture for FleetRune tests"
    ],
    "content-hash": "f1e2d3c4b5a69788f1e2d3c4b5a69788",
    "packages": [
        {
            "name": "composer/installers",
            "version": "v2.3.0",
            "source": {"type": "git", "url": "https://github.invalid/composer/installers.git", "reference": "12fb2dfe5e16183de69e784a7b84046c43d97e8e"},
            "type": "composer-plugin",
            "description": "A multi-framework Composer library installer"
        },
        {
            "name": "roots/wordpress",
            "version": "6.6.2",
            "type": "metapackage",
            "description": "WordPress is open source software you can use to create a beautiful website, blog, or app."
        },
        {
            "name": "roots/bedrock-autoloader",
            "version": "1.0.4",
            "type": "library"
        },
        {
            "name": "roots/bedrock-disallow-indexing",
            "version": "2.0.0",
            "type": "wordpress-muplugin"
        },
        {
            "name": "vlucas/phpdotenv",
            "version": "v5.6.1",
            "type": "library"
        },
        {
            "name": "wpackagist-plugin/akismet",
            "version": "5.3.5",
            "source": {"type": "svn", "url": "https://plugins.svn.wordpress.org/akismet/", "reference": "tags/5.3.5"},
            "dist": {"type": "zip", "url": "https://downloads.wordpress.org/plugin/akismet.5.3.5.zip"},
            "type": "wordpress-plugin",
            "homepage": "https://wordpress.org/plugins/akismet/"
        },
        {
            "name": "wpackagist-plugin/wordpress-seo",
            "version": "23.9",
            "dist": {"type": "zip", "url": "https://downloads.wordpress.org/plugin/wordpress-seo.23.9.zip"},
            "type": "wordpress-plugin"
        },
        {
            "name": "acme/private-toolkit",
            "version": "dev-main",
            "source": {"type": "git", "url": "https://deploy:""" + LOCK_MARK + """@git.acme.invalid/private-toolkit.git", "reference": "0123456789abcdef0123456789abcdef01234567"},
            "type": "library",
            "notification-url": "https://packages.acme.invalid/notify?token=""" + LOCK_MARK + """"
        }
    ],
    "packages-dev": [
        {
            "name": "roave/security-advisories",
            "version": "dev-latest",
            "type": "metapackage"
        },
        {
            "name": "squizlabs/php_codesniffer",
            "version": "3.11.2",
            "type": "library"
        },
        {
            "name": "wpackagist-plugin/query-monitor",
            "version": "3.17.0",
            "type": "wordpress-plugin"
        }
    ],
    "aliases": [],
    "minimum-stability": "dev",
    "stability-flags": {"roave/security-advisories": 20},
    "prefer-stable": true,
    "prefer-lowest": false,
    "platform": {"php": ">=8.1"},
    "platform-dev": [],
    "plugin-api-version": "2.6.0"
}
""")

# ---------------------------------------------------------------- subdir
D = "subdir"
core(D, "wp", "6.5.5")
w(D, "index.php", "<?php\ndefine( 'WP_USE_THEMES', true );\nrequire __DIR__ . '/wp/wp-blog-header.php';\n")
w(D, "wp-config.php", WP_CONFIG)
w(D, "content/plugins/akismet/akismet.php", plugin("Akismet Anti-spam: Spam Protection", "5.3.3"))
w(D, "content/plugins/hello.php", plugin("Hello Dolly", "1.7.2"))
w(D, "content/themes/twentytwentyfour/style.css", theme("Twenty Twenty-Four", "1.2", {"Requires at least": "6.4", "Requires PHP": "7.0"}))

# ---------------------------------------------------------------- ambiguous
A = "ambiguous"
core(A, "", "6.7.1")
core(A, "web/wp", "6.4.3")
w(A, "wp-content/plugins/hello.php", plugin("Hello Dolly", "1.7.2"))
w(A, "wp-content/themes/twentytwentyfive/style.css", theme("Twenty Twenty-Five", "1.0"))
w(A, "web/app/plugins/akismet/akismet.php", plugin("Akismet Anti-spam: Spam Protection", "5.3.5"))
w(A, "web/app/themes/agency-theme/style.css", theme("Agency Theme", "2.1.0"))

# ---------------------------------------------------------------- not-wordpress
N = "not-wordpress"
w(N, "composer.json", '{"name": "acme/app", "require": {"php": ">=8.2"}}\n')
w(N, "public/index.php", "<?php\nrequire __DIR__ . '/../src/App.php';\n(new App())->run();\n")
w(N, "src/App.php", "<?php\nfinal class App { public function run(): void { echo 'hello'; } }\n")
# Folder names alone must not make this look like WordPress.
w(N, "wp-includes/functions.php", "<?php\n// Not WordPress: there is no version.php.\n")
w(N, "wp-content/plugins/fake/fake.php", plugin("Fake", "1.0.0"))
w(N, "web/wp/readme.html", "<html></html>\n")

# ---------------------------------------------------------------- hostile
H = "hostile"
w(H, "wp-includes/version.php", """<?php
/**
 * Hostile fixture: the version is computed, so it must be reported as unknown.
 *
 * $wp_version = '1.0.0';
 */
// $wp_version = '9.9.9';
# $wp_version = '8.8.8';
$decoy = '$wp_version = "7.7.7";';
$wp_version = '6.7' . '.1';
""")
w(H, "wp-config.php", WP_CONFIG)
w(H, ".env", DOTENV)
HP = "wp-content/plugins/"
w(H, HP + "ansi-version/ansi-version.php", plugin("ANSI Version", "\x1b[31m1.0.0\x1b[0m"))
w(H, HP + "control-chars/control-chars.php",
  plugin("Control \x07\x1b]0;owned\x07 Chars", "2.0.0", {"Requires PHP": "7.\x004", "Requires at least": "6.\x085"}))
w(H, HP + "long-values/long-values.php", plugin("Long Values", "1" * 5000, {"Requires PHP": "8." + "9" * 100}))
w(H, HP + "bad-utf8/bad-utf8.php",
  b"<?php\n/**\n * Plugin Name: Bad UTF-8 \xff\xfe\xc0\xaf\n * Version: 1.0\xff\xfe\n"
  b" * Requires PHP: \xed\xa0\x80\n */\n\ndefined( 'ABSPATH' ) || exit;\n")
w(H, HP + "injection-uri/injection-uri.php",
  plugin("Injection URI", "1.2.3", {"Update URI": "https://license-" + CANARY + "@updates.invalid/\x1b[31m$(id)"}))
w(H, HP + "my plugin/my-plugin.php", plugin("Space In Directory", "1.0.0"))
w(H, HP + "evil;$(touch pwned)&/evil.php", plugin("Shell Metacharacters", "1.0.0"))
w(H, HP + "headerless/readme.php", "<?php\n// No Plugin Name header: not a plugin.\n")
w(H, HP + "dangerous/dangerous.php", plugin("Dangerous If Executed", "1.0.0", body="""
// If anything ever executes this file, these side effects reveal it.
file_put_contents( __DIR__ . '/EXECUTED', 'executed' );
@exec( 'touch /tmp/fleetrune-fixture-executed' );
"""))
huge = ("<?php\n/**\n * Plugin Name: Huge Header\n * Description: " + "A" * (1 << 20)
        + "\n * Version: 6.6.6\n */\n")
w(H, HP + "huge/huge.php", huge)
w(H, "wp-content/mu-plugins/escape.php", plugin("\x1b]0;owned\x07Escape MU", "1.0"))
HT = "wp-content/themes/"
w(H, HT + "ok-theme/style.css", theme("OK Theme", "1.0"))
w(H, HT + "broken/style.css", "/*\nVersion: 1.0\nDescription: no Theme Name header\n*/\n")
w(H, HT + "evil-template/style.css", theme("Evil Template", "1.0", {"Template": "../../../etc/passwd"}))
w(H, HT + "no-stylesheet/index.php", SILENCE)
print("ok")
