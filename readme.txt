=== Sensible Security Headers ===
Contributors: roled-uk
Tags: security, headers, https, hsts, content security policy
Requires at least: 6.4
Tested up to: 6.9
Requires PHP: 7.4
Stable tag: 1.0.0
License: GPL-2.0-or-later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Configure HTTP security headers for your WordPress site from a simple settings page.

== Description ==

Sensible Security Headers sends configurable HTTP security headers on WordPress responses and the login page. The settings page includes a live preview, and a Site Health test checks whether HSTS is enabled on an HTTPS site.

By default, the plugin enables HSTS for HTTPS requests with a max-age of 31536000 seconds, X-Content-Type-Options with nosniff, Referrer-Policy with strict-origin-when-cross-origin, X-Frame-Options with SAMEORIGIN, and Permissions-Policy restricting camera, microphone and geolocation. Cross-Origin-Opener-Policy and Content-Security-Policy are off by default. CSP supports report-only and enforce modes.

Existing headers set by the server or other plugins are preserved only when PHP can see them. Server-level headers added by Apache or nginx are invisible to PHP and may be duplicated. The preview does not account for existing headers or custom filters; check actual responses after changing settings.

== Installation ==

1. Download the release zip from the GitHub repository and upload it through Plugins > Add New > Upload Plugin, or clone the repository into wp-content/plugins/sensible-security-headers.
2. Activate the plugin.
3. Open Settings > Security headers to review and save the settings.

== Frequently Asked Questions ==

= When is HSTS sent? =

HSTS is sent only on HTTPS requests when enabled. Enable includeSubDomains only when every subdomain supports HTTPS. Preload requires includeSubDomains and a max-age of at least 31536000 seconds; the directive does not submit the site to a preload list.

= How should I enable Content-Security-Policy? =

Enter a policy and test it in report-only mode first. Enforcing a policy can block site resources. The plugin checks directive structure but does not check whether the policy works for your site.

= What does the Site Health test check? =

It reports good when HSTS is enabled in the plugin and the site uses HTTPS; otherwise it recommends enabling HSTS on an HTTPS site. It does not inspect the response received by a browser.

= Can developers change the headers? =

Yes. The sensible_security_headers filter receives the array of header names and values before headers already visible to PHP are skipped. See README.md for an example.

= What happens when I delete the plugin? =

Its saved settings are removed on uninstall.

== Changelog ==

= 1.0.0 =
* Initial release with configurable security headers, a live preview, a filter and a Site Health test.
