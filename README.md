# Sensible Security Headers

[![CI](https://github.com/roled-uk/sensible-security-headers/actions/workflows/ci.yml/badge.svg)](https://github.com/roled-uk/sensible-security-headers/actions/workflows/ci.yml) [![Licence: GPL v2+](https://img.shields.io/badge/Licence-GPL%20v2%2B-blue.svg)](LICENSE)

Sensible Security Headers is a WordPress plugin for site owners and developers who want to configure HTTP security headers from the dashboard. It supplies defaults for common browser protections and lets you adjust policies for your site.

- Sends configurable headers on WordPress responses and the login page.
- Shows a live preview of settings before they are saved.
- Adds a Site Health test for HSTS and HTTPS.

## Installation and usage

WordPress 6.4 or newer and PHP 7.4 or newer are required. Download the release zip from [GitHub releases](https://github.com/roled-uk/sensible-security-headers/releases), upload it through **Plugins > Add New > Upload Plugin**, and activate it. Alternatively, clone this repository into `wp-content/plugins/sensible-security-headers` and activate the plugin. Composer is not needed to run it.

Open **Settings > Security headers** to review and save the settings. The live preview uses the current form values and the HTTPS status of the site URL. It does not account for existing headers or custom filters, which may change the actual response. Deleting the plugin removes its saved settings.

## Headers and defaults

| Header | Default | Options |
| --- | --- | --- |
| `Strict-Transport-Security` | On for HTTPS requests; `max-age=31536000` | Set a non-negative max-age in seconds; optionally enable `includeSubDomains` and `preload`. |
| `X-Content-Type-Options` | On: `nosniff` | Enable or disable. |
| `Referrer-Policy` | On: `strict-origin-when-cross-origin` | Enable or disable; choose from eight supported policies. |
| `X-Frame-Options` | On: `SAMEORIGIN` | Enable or disable; choose `SAMEORIGIN` or `DENY`. |
| `Permissions-Policy` | On: `camera=(), microphone=(), geolocation=()` | Enable or disable; enter a comma-separated policy. |
| `Cross-Origin-Opener-Policy` | Off; value `same-origin` | Enable and choose `same-origin` or `same-origin-allow-popups`. |
| `Content-Security-Policy` | Off; empty policy | Choose off, report-only or enforce and enter a policy. |

Enable HSTS `includeSubDomains` only when every subdomain supports HTTPS. Preload requires `includeSubDomains` and a max-age of at least 31536000 seconds; sending the directive does not submit the site to a preload list. Cross-Origin-Opener-Policy can disrupt sign-in pop-ups. Test CSP in report-only mode first: enforcement can block resources. An active CSP must have a non-empty policy.

For an HTTPS site with the defaults, the preview contains:

```text
Strict-Transport-Security: max-age=31536000
X-Content-Type-Options: nosniff
Referrer-Policy: strict-origin-when-cross-origin
X-Frame-Options: SAMEORIGIN
Permissions-Policy: camera=(), microphone=(), geolocation=()
```

## Filter

The `sensible_security_headers` filter receives the final array of header names and values before existing headers are skipped. For example, code in a custom plugin can add an origin to the permissions policy:

```php
add_filter( 'sensible_security_headers', function ( $headers ) {
    $headers['Permissions-Policy'] = 'camera=(self "https://example.com")';
    return $headers;
} );
```

## Site Health and limitations

Under **Tools > Site Health**, the HTTPS security headers test reports good when HSTS is enabled in the plugin and the site uses HTTPS; otherwise it recommends enabling HSTS on an HTTPS site. It checks settings, not the headers actually received by a browser.

Existing headers set by the server or other plugins are not overwritten only when PHP can see them. Server-level headers added by Apache or nginx are invisible to PHP and may be duplicated. If headers have already been sent, the plugin sends none. CSP validation checks directive structure, not whether the policy works for the site; inspect actual responses and test your site after changing settings. These headers do not replace a security audit.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for setup and tests.

## Security

See [SECURITY.md](SECURITY.md) for vulnerability reporting.

## Licence

[GPL-2.0-or-later](LICENSE).
