"""Site recipes for the real-world FleetRune test.

Each site lists the downloads it needs (resolved to pinned URLs in
manifest.json by `run.py resolve`) and where they go. Awkward real-world
cases (renamed folder, child theme, mu-plugin loader, BOM/CRLF style.css,
...) are applied by run.py's build step; they are listed here so the recipe
is in one place.

Nothing downloaded is ever executed: archives are extracted with Python's
zipfile module (paths checked) and only read by the scanner and by
groundtruth.py.
"""

WP_LATEST = "latest"  # resolved to a concrete wordpress-X.Y.zip by `resolve`

POPULAR_PLUGINS = [
    "woocommerce", "elementor", "contact-form-7", "wordpress-seo", "akismet",
    "jetpack", "wordfence", "wpforms-lite", "classic-editor",
    "all-in-one-seo-pack", "litespeed-cache", "updraftplus",
    "really-simple-ssl", "google-site-kit", "wp-mail-smtp", "redirection",
    "duplicate-post", "advanced-custom-fields", "wp-super-cache",
    "w3-total-cache", "mailchimp-for-wp", "ninja-forms", "tablepress",
    "query-monitor", "user-role-editor", "wp-optimize", "loco-translate",
    "regenerate-thumbnails", "health-check", "hello-dolly",
    "limit-login-attempts-reloaded", "autoptimize", "sucuri-scanner",
    "wp-fastest-cache", "cookie-notice", "code-snippets", "the-events-calendar",
    "bbpress", "buddypress", "polylang",
]

POPULAR_THEMES = [
    "twentytwentyfive", "twentytwentyfour", "astra", "generatepress", "oceanwp",
    "kadence", "hello-elementor", "neve", "storefront", "blocksy",
]

# Each download: (kind, slug, version) with version "latest" for
# latest-stable. kind is core, plugin, theme or github.
SITES = {
    # (a) current WordPress with ~40 popular plugins and 10 themes.
    "a-modern": {
        "layout": "standard",
        "core": ("core", "wordpress", "latest"),
        "plugins": [("plugin", s, "latest") for s in POPULAR_PLUGINS]
        # Renamed folder: an old WooCommerce kept next to the current one.
        + [("plugin", "woocommerce", "5.0.0", "woocommerce-old")],
        "themes": [("theme", s, "latest") for s in POPULAR_THEMES],
        "extras": ["child-theme", "mu-loader", "bom-crlf-themes", "multi-header-plugin"],
    },
    # (b) WordPress 5.8 with plugin versions from 2020-2023.
    "b-legacy58": {
        "layout": "standard",
        "core": ("core", "wordpress", "5.8"),
        "plugins": [
            ("plugin", "contact-form-7", "5.3.1"),
            ("plugin", "woocommerce", "5.0.0"),
            ("plugin", "elementor", "3.0.0"),
            ("plugin", "wordpress-seo", "15.0"),
            ("plugin", "akismet", "4.1.6"),
            ("plugin", "ultimate-member", "2.6.6"),
            ("plugin", "essential-addons-for-elementor-lite", "5.7.2"),
            ("plugin", "loginizer", "1.6.3"),
            ("plugin", "duplicator", "1.3.26"),
            ("plugin", "wp-super-cache", "1.4.8"),
        ],
        "themes": [
            ("theme", "astra", "2.0.0"),
            ("theme", "twentyseventeen", "1.0"),
        ],
        "extras": ["mu-loader"],
    },
    # (b) a 4.x release.
    "b-legacy47": {
        "layout": "standard",
        "core": ("core", "wordpress", "4.7.1"),
        "plugins": [
            ("plugin", "akismet", "3.3"),
            ("plugin", "contact-form-7", "5.3.2"),
            ("plugin", "elementor", "3.6.2"),
        ],
        "themes": [],
        "extras": [],
    },
    # (c) Bedrock layout assembled by hand (no Composer run).
    "c-bedrock": {
        "layout": "bedrock",
        "core": ("core", "wordpress", "latest"),
        "skeleton": ("github", "roots/bedrock", "1.32.0"),
        "autoloader": ("github", "roots/bedrock-autoloader", "1.1.0"),
        "plugins": [
            ("plugin", "wordpress-seo", "latest"),
            ("plugin", "advanced-custom-fields", "latest"),
            ("plugin", "wp-mail-smtp", "latest"),
            ("plugin", "redirection", "latest"),
            ("plugin", "query-monitor", "latest"),
            ("plugin", "classic-editor", "latest"),
            ("plugin", "contact-form-7", "5.3.1"),
        ],
        # Plugins placed in mu-plugins/<dir>/ as Bedrock's autoloader expects.
        "mu_dirs": [("plugin", "wp-crontrol", "latest")],
        "themes": [
            ("theme", "twentytwentyfive", "latest"),
            ("theme", "generatepress", "latest"),
        ],
        "extras": ["child-theme-bedrock", "composer-lock"],
    },
    # (d) a hand-managed site with the leftovers real sites accumulate:
    # Finder/browser duplicate folders, a double-nested upload, macOS
    # AppleDouble files, a symlinked shared plugin, a non-ASCII folder name,
    # a second plugin header in one folder, a theme group folder, a theme
    # folder without style.css and a style.css without a Theme Name.
    "d-messy": {
        "layout": "standard",
        "core": ("core", "wordpress", "5.8"),
        "plugins": [
            ("plugin", "akismet", "4.1.6"),
            ("plugin", "akismet", "latest", "akismet copy"),
            ("plugin", "contact-form-7", "5.3.2", "contact-form-7 (1)"),
            ("plugin", "hello-dolly", "latest"),
            ("plugin", "classic-editor", "latest"),
        ],
        "themes": [("theme", "twentyseventeen", "1.0")],
        "extras": ["messy"],
    },
    # (e) WordPress in a subdirectory with a moved content directory
    # (wp/ and content/), as in WordPress Skeleton-style projects. Needs
    # --core-dir=wp --content-dir=content.
    "e-custom": {
        "layout": "custom",
        "core_dir": "wp",
        "content_dir": "content",
        "core": ("core", "wordpress", "4.7.1"),
        "plugins": [("plugin", "contact-form-7", "5.3.1"), ("plugin", "akismet", "3.3")],
        "themes": [],
        "extras": [],
    },
}
