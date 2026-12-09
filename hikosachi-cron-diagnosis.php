<?php
/**
 * WP-Cron が止まっている原因の判定（v3.5.2〜）
 *
 * 設定画面で「WP-Cron が止まっている」ときだけ、このサイトから自分の wp-cron.php へ POST して応答のステータスを見る。
 * - wp-cron.php は POST の本文があると WordPress を読み込む前に終了する（予約処理は動かない）ので、副作用はない。
 * - 送るのは意味のない値だけで、パスワードやキーは送らない。見るのはステータスコードだけ。
 * - 転送には従わない（従うと GET に変わって予約処理が本当に動くため）。WP-Cron 自体も転送先へは届かない。
 * - 証明書の確認は WordPress 本体の WP-Cron と同じ扱い（https_local_ssl_verify。既定は確認しない）。秘密を送らないので、
 *   誤るのは判定だけ。
 * 結果は 1 時間保存し、設定画面を開くたびに通信しない。
 */

if (!defined('ABSPATH')) exit;

define('HIKOSACHI_CRON_PROBE_KEY', 'hikosachi_cron_probe');

/** 戻り値: ['cause' => disabled|alternate|auth|forbidden|redirect|unreachable|http_error|reachable, 'code' => HTTP ステータス（なければ 0）] */
function hikosachi_diagnose_cron() {
    if (defined('DISABLE_WP_CRON') && DISABLE_WP_CRON) return ['cause' => 'disabled', 'code' => 0];
    if (defined('ALTERNATE_WP_CRON') && ALTERNATE_WP_CRON) return ['cause' => 'alternate', 'code' => 0];

    $cached = get_transient(HIKOSACHI_CRON_PROBE_KEY);
    if (is_array($cached) && isset($cached['cause'], $cached['code'])) return $cached;

    $response = wp_remote_post(site_url('wp-cron.php'), [
        'body'        => ['hikosachi_probe' => '1'],
        'timeout'     => 5,
        'redirection' => 0,
        // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- WordPress core filter, applied exactly as core does for its own wp-cron.php request (spawn_cron()).
        'sslverify'   => apply_filters('https_local_ssl_verify', false),
        'user-agent'  => 'Hikosachi-WP/' . HIKOSACHI_PROTECTOR_VERSION . ' cron-check',
    ]);
    $result = hikosachi_cron_cause_from_response($response);
    set_transient(HIKOSACHI_CRON_PROBE_KEY, $result, HOUR_IN_SECONDS);
    return $result;
}

/**
 * 設定画面の「もう一度確かめる」（v3.9.1〜）。保存した結果を消して診断し直す。
 * 届くようになっていれば、止まっていた予約処理をすぐ動かす（本体の spawn_cron()。次の訪問を待たずに表示が戻る）。
 */
function hikosachi_cron_recheck() {
    delete_transient(HIKOSACHI_CRON_PROBE_KEY);
    $result = hikosachi_diagnose_cron();
    if ($result['cause'] === 'reachable' && function_exists('spawn_cron')) spawn_cron();
    return $result;
}

/** 認証の対象から wp-cron.php だけを外す .htaccess の追記例（Apache 2.4・LiteSpeed）。画面に出してコピーしてもらうだけで、書き込みはしない */
function hikosachi_cron_htaccess_snippet() {
    return "# BEGIN Hikosachi WP-Cron\n<Files \"wp-cron.php\">\n    Require all granted\n</Files>\n# END Hikosachi WP-Cron";
}

/**
 * サーバーの cron から呼ぶときのコマンドの例（15 分ごと）。php の場所はサーバーによって違う。
 * パスは引用符で囲む（空白を含むパスでも壊れないように）。マルチサイトでサーバーを管理しない管理者には、サーバーのパスを見せない。
 */
function hikosachi_cron_server_command() {
    $path = (is_multisite() && !is_super_admin()) ? '/path/to/wordpress/' : ABSPATH;
    return '*/15 * * * * php "' . $path . 'wp-cron.php" > /dev/null 2>&1';
}

function hikosachi_cron_cause_from_response($response) {
    if (is_wp_error($response)) return ['cause' => 'unreachable', 'code' => 0];
    $code = (int)wp_remote_retrieve_response_code($response);
    if ($code === 401) $cause = 'auth';
    elseif ($code === 403) $cause = 'forbidden';
    elseif ($code >= 300 && $code < 400) $cause = 'redirect';
    elseif ($code >= 200 && $code < 300) $cause = 'reachable';
    else $cause = 'http_error';
    return ['cause' => $cause, 'code' => $code];
}

/**
 * 原因ごとの案内。['title' => 見出し, 'body' => 本文の段落の配列]（どれも表示時にエスケープする平文）。
 */
function hikosachi_cron_cause_message($result) {
    $fallback = __('Hikosachi still updates the blocklist as a backup every 2 hours when the site has visitors.', 'hikosachi-protector');
    switch ($result['cause']) {
        case 'auth':
            return [
                'title' => __('WordPress scheduled tasks (WP-Cron) are not running because the site requires authentication (for example, Basic authentication).', 'hikosachi-protector'),
                'body'  => [
                    __('Hikosachi updates the blocklist every 2 hours when someone who has passed the authentication visits the site. If the whole site is behind authentication, attacks that do not pass it never reach WordPress, so a longer update interval has little impact on security.', 'hikosachi-protector'),
                    __('Scheduled tasks of other plugins and of WordPress itself (automatic updates, scheduled posts, etc.) are also stopped. To run them, call wp-cron.php from a server cron job, or exclude wp-cron.php from the authentication.', 'hikosachi-protector'),
                ],
            ];
        case 'disabled':
            return [
                'title' => __('DISABLE_WP_CRON is enabled in wp-config.php.', 'hikosachi-protector'),
                'body'  => [__('Scheduled tasks do not run unless a server cron job calls wp-cron.php.', 'hikosachi-protector'), $fallback],
            ];
        case 'alternate':
            return [
                'title' => __('ALTERNATE_WP_CRON is enabled in wp-config.php, but scheduled tasks are not running.', 'hikosachi-protector'),
                'body'  => [$fallback],
            ];
        case 'forbidden':
            return [
                'title' => __('Requests from this site to wp-cron.php are being refused.', 'hikosachi-protector'),
                'body'  => [__('Please check your hosting WAF, IP restrictions, and security plugin settings.', 'hikosachi-protector'), $fallback],
            ];
        case 'redirect':
            return [
                'title' => __('Requests to wp-cron.php are redirected to another URL.', 'hikosachi-protector'),
                'body'  => [__('Please check that the WordPress Address in Settings > General (http or https, with or without www) matches the actual URL of the site.', 'hikosachi-protector'), $fallback],
            ];
        case 'unreachable':
            return [
                'title' => __('This site cannot connect to itself (wp-cron.php).', 'hikosachi-protector'),
                'body'  => [__('Some servers block connections to themselves. Please contact your hosting provider.', 'hikosachi-protector'), $fallback],
            ];
        case 'reachable':
            return [
                'title' => __('Automatic updates (WP-Cron) are not running on schedule.', 'hikosachi-protector'),
                'body'  => [__('wp-cron.php is reachable. The site may have few visitors, or a page cache may be serving pages without running WordPress.', 'hikosachi-protector'), $fallback],
            ];
        default:
            return [
                'title' => __('Automatic updates (WP-Cron) may not be running.', 'hikosachi-protector'),
                'body'  => [__('The request to wp-cron.php returned an error.', 'hikosachi-protector'), $fallback],
            ];
    }
}
