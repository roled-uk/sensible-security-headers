# Contributing

Clone the repository and install development dependencies with Composer:

```sh
composer install
```

Run the unit tests and WordPress Coding Standards checks with:

```sh
composer test
composer lint
```

The unit tests cover header construction and settings validation without a WordPress installation. CI runs the tests on PHP 7.4, 8.1, 8.3 and 8.4, and runs the coding standards check on PHP 8.3.

For a local WordPress site, start the configured environment with:

```sh
npx @wordpress/env start
```

The site is available at http://localhost:8888. The environment requires Docker; it loads this repository as a plugin.

Follow the existing PHP and WordPress coding style. Use UK spelling in documentation and messages. Keep pull requests small, add or update tests for changed behaviour, and run the relevant checks before submitting. Describe what changed, why and how you tested it. Use `example.com` in examples and remove credentials, personal data and private site details from reports.

For vulnerabilities, follow [SECURITY.md](SECURITY.md).
