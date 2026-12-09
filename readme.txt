=== Hikosachi Protector ===
Contributors: grooveline
Tags: security, firewall, ip blocking, brute force, threat intelligence
Requires at least: 5.6
Tested up to: 7.2
Requires PHP: 7.0
Stable tag: 3.9.2
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Blocks malicious IP addresses with Hikosachi, a shared threat intelligence network built from attacks detected on participating WordPress sites.

== Description ==

Hikosachi Protector connects your site to [Hikosachi](https://hikosachi.com/), a threat intelligence service operated in Japan. Attacks detected on participating sites (password guessing, vulnerability scans, malicious uploads) are collected, evaluated, and shared back as a blocklist, so every site benefits from what the others have seen.

**This plugin requires the Hikosachi service.** It does not connect to the service until you either enter an API key or choose the free public blocklist on the settings page. See "External services" below for exactly what is sent.

= Features =

* **IP blocking** – Requests from IP addresses on the Hikosachi blocklist receive a 403 response. The list is updated every hour.
* **Login protection** – Failed logins and failed Application Password authentications are detected and, with an API key, reported to the network.
* **XML-RPC blocking** – Requests to xmlrpc.php, a common target of password guessing, are refused.
* **Upload attack detection** – Attempts by visitors (or low-privilege users) to upload PHP files, requests for PHP files under wp-content/uploads, and path traversal patterns are refused.
* **Vulnerability alerts** (optional, API key required) – Your installed plugin and theme versions are checked against a vulnerability database, and you are notified by email if your site is affected.
* **Dashboard and login only from Japan** (optional, Professional plan or higher) – Refuses access to wp-admin and wp-login.php from IP addresses outside Japan, with an allowlist for your own addresses.
* **File and administrator check** (optional, off by default) – Once a day, compares WordPress files with the official checksums, lists PHP and other executable files in the uploads folder, and reports administrators added since you last reviewed. The results stay on your site unless you choose to send the counts (not file names or user names) to Hikosachi for the monthly report. It also reports .htaccess or .user.ini files in uploads that make files run as PHP. It cannot check premium plugins that are not on WordPress.org, and it cannot detect an attacker who already has administrator access and marks the results as reviewed. It only reports; nothing is deleted or blocked.
* **WP-Cron diagnosis** – If scheduled updates stop running, the settings page explains the likely cause (Basic authentication, DISABLE_WP_CRON, WAF, redirects), and the blocklist keeps updating as a backup when the site has visitors.
* **Site badge** (optional, off by default) – A small "Protected by Hikosachi" badge you can choose to show.

= Free and paid use =

* **Free public blocklist** – No account needed. Check "Use the free public blocklist" on the settings page.
* **API key** – With a Hikosachi account, the site receives the full blocklist and reports the attacks it detects, which improves the list for everyone. Vulnerability alerts and the Japan-only restriction are provided by the service on the plans listed at [hikosachi.com](https://hikosachi.com/).

All code in this plugin is included and active. Paid plans change what the Hikosachi service provides, not what the plugin can do.

The Hikosachi service, its member pages, and support are provided in Japanese, and paid plans are billed in Japanese yen.

== External services ==

This plugin connects to the Hikosachi service (https://hikosachi.com/), operated by inexio LLC (アイネクシオ合同会社), Japan. Nothing is sent to the service until you enter an API key or enable the free public blocklist on **Settings > Hikosachi**.

* Terms of service: https://hikosachi.com/terms.php
* Privacy policy: https://hikosachi.com/privacy.php

= 1. Blocklist download =

* **Endpoint:** https://hikosachi.com/api/feed.php
* **When:** Right after you save the settings, every hour via WP-Cron, when you press "Update the blocklist now", and as a backup at the end of a page view if the last download was more than 2 hours ago.
* **Data sent:** Your API key (if entered) and a User-Agent header containing the plugin version and your site URL (home_url). The site URL is used to count the number of sites on your plan.

= 2. Attack reports (API key only) =

* **Endpoint:** https://hikosachi.com/api/report.php
* **When:** The plugin counts failed logins, failed Application Password authentications, requests to xmlrpc.php, upload attack patterns, and accesses from blocked IP addresses, and sends them together with the hourly blocklist update. Until then they are stored in your site's database (only the items listed below, for up to 24 hours).
* **Data sent:** Your API key, a User-Agent header containing the plugin version and your site URL, and for each IP address and attack type: the IP address, the attack type, the number of times it was detected, the time of the last detection, and the requested URL (including its query string) and User-Agent of the last request. Reported IP addresses are evaluated and may be added to the blocklist shared with other users. Usernames, passwords, and information about members or customers are not sent.

= 3. Vulnerability alerts (API key only, off by default) =

* **Endpoint:** https://hikosachi.com/api/inventory.php
* **When:** Once a day and about one minute after plugins or themes are installed, updated, activated, deactivated, or deleted – only after you enable "Vulnerability alerts".
* **Data sent:** Your API key, the site URL, the WordPress, PHP, and plugin versions, and the slug, version, and active state of every installed plugin and theme.
* **Counts from the file and administrator check (off by default):** Only if you also enable "Send the counts to Hikosachi to include them in the monthly report", the time of the last check and these numbers are added: changed, missing, and unknown WordPress files, executable files in the uploads folder, the number of administrators, and how many were added or removed since you last reviewed, and whether the check could not finish. File names and user names are not sent. The counts are also sent about one minute after each daily check.

= 4. IP ranges for Japan (API key only, off by default) =

* **Endpoint:** https://hikosachi.com/api/country-ranges.php
* **When:** When you enable "Allow the dashboard and login only from Japan" and then once a day, only while that option is enabled.
* **Data sent:** Your API key and a User-Agent header containing the plugin version and your site URL. The ranges are derived from the public allocation records of APNIC.

= 5. WordPress core checksums (WordPress.org, off by default) =

* **Endpoint:** https://api.wordpress.org/core/checksums/1.0/ (through the WordPress function get_core_checksums())
* **When:** Once a day and when you press "Run the check now" – only after you enable "File and administrator check".
* **Data sent:** Your WordPress version and locale. WordPress.org privacy policy: https://wordpress.org/about/privacy/

= Connections to your own site =

When the settings page shows that WP-Cron is not running, the plugin sends one request from your server to your own wp-cron.php to find out why. The request has a dummy POST body, which makes WordPress exit before running any tasks, and only the HTTP status code is used. No data leaves your site.

== Installation ==

1. Install and activate the plugin from **Plugins > Add New**.
2. Open **Settings > Hikosachi**.
3. Enter your API key from the [Hikosachi member page](https://hikosachi.com/my/), or check **Use the free public blocklist**.
4. Save. The first blocklist is downloaded right away and then updated every hour.

== Frequently Asked Questions ==

= Does the plugin work without an account? =

Yes. Check "Use the free public blocklist" on the settings page. Attack reports, vulnerability alerts, and the Japan-only restriction require an API key.

= I use Jetpack or a mobile app that needs XML-RPC. =

This plugin refuses all requests to xmlrpc.php. If you rely on XML-RPC, this plugin is not a good fit for your site.

= My site is behind Cloudflare or a reverse proxy. =

The CF-Connecting-IP header is used only when the request actually comes from a Cloudflare edge server or a private/loopback address. If you use another reverse proxy that sets X-Forwarded-For, add `define( 'HIKOSACHI_TRUST_XFF', true );` to wp-config.php. Do not add it otherwise, because the header can be forged.

= I locked myself out with the Japan-only restriction. =

Add `define( 'HIKOSACHI_DISABLE_COUNTRY_LIMIT', true );` to wp-config.php. The restriction stops immediately. The plugin also refuses to enable the restriction if your current IP address would be blocked.

= Are logged-in editors blocked? =

Requests to the REST API, admin-ajax.php, and admin-post.php from users who can edit posts are not blocked, so automatic saving and integrations keep working. For the REST API, this applies to users logged in to WordPress and to requests authenticated with an Application Password. Low-privilege accounts (such as subscribers) are not exempt.

= What happens when I delete the plugin? =

All settings, the cached blocklist, and scheduled tasks are removed. Deactivating keeps your settings.

== Screenshots ==

1. Settings page with the current status, API key, and optional features.

== Changelog ==

= 3.9.2 =
* Fixed: REST API requests authenticated with an Application Password by a user who can edit posts (for example, publishing from a CI/CD service) were blocked when they came from an IP address on the blocklist. The plugin now checks the Application Password itself, in the same way WordPress does for REST API requests. Requests without valid credentials and requests from users who cannot edit posts are still blocked.
* A request is now treated as a REST API request only when its path starts with the REST API address of the site (or it uses the rest_route parameter), not when /wp-json appears anywhere in the URL.

= 3.9.1 =
* When WP-Cron is blocked by Basic authentication, the settings page now shows how to fix it: lines to add to .htaccess or a server cron job, each with a Copy button, and a "Check again" button.
* "Next automatic update" now says that the blocklist is updated every 2 hours on site visits when WP-Cron is not running but the backup update is working, instead of showing an overdue time.

= 3.9.0 =
* New option in "File and administrator check": send only the counts (no file names or user names) to Hikosachi so that they appear in the monthly report for your sites. It is off by default and requires an API key and "Vulnerability alerts".

= 3.8.0 =
* Attack reports are now counted on your site and sent together once an hour instead of one request per attack. This greatly reduces the number of connections to hikosachi.com on sites under heavy attack.
* If a connection to hikosachi.com fails or is refused before it reaches the service (for example, by a firewall at the hosting company), it is retried once over IPv4.
* When the hosting company or a firewall blocks the connection, the settings page now says so instead of reporting that the API key is invalid.
* The saved IP ranges for Japan are no longer deleted when the connection is blocked before it reaches the service.

= 3.7.0 =
* New: File and administrator check (optional, off by default). Once a day, WordPress files are compared with the official checksums, executable files in the uploads folder are listed, and new administrators are reported on the settings page. Nothing is sent to hikosachi.com, and nothing is deleted or blocked.
* When the site uses the free public blocklist, the settings page shows what the Professional plan adds, with a link to the plans. It can be dismissed and is not shown on other screens.
* The bundled Japanese translation now matches the translation approved on translate.wordpress.org.

= 3.6.1 =
* The Japanese translation is bundled so that Japanese sites keep a Japanese interface until the language pack is available.

= 3.6.0 =
* Prepared for the WordPress.org plugin directory.
* Nothing is sent to hikosachi.com until an API key is entered or the free public blocklist is enabled. Sites that already downloaded the free list with an earlier version keep using it.
* The site badge is now off by default and shown only if you enable it.
* Updates are now delivered from WordPress.org.
* The interface is now translatable (English base, Japanese translation available).
* Added uninstall cleanup and a Settings link on the Plugins screen.

= 3.5.2 =
* The settings page explains why WP-Cron is not running and shows times with the site time zone.

= 3.5.1 =
* Backup blocklist update when WP-Cron is not running. The reason for a failed download and the current plan are shown.

= 3.5.0 =
* Optional restriction of the dashboard and login page to Japan (Professional plan or higher).

= 3.4.0 =
* Optional vulnerability alerts for installed plugins and themes.

== Upgrade Notice ==

= 3.6.1 =
First release on WordPress.org. Sites that already used the free public blocklist keep using it. The site badge is now hidden unless you turn it on.

= 3.6.0 =
Sites that already used the free public blocklist keep using it. The site badge is now hidden unless you turn it on.
