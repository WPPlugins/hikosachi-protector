<?php
/**
 * 管理画面：設定ページ・設定の保存・お知らせ（v3.6.0 に hikosachi-protector.php から分けた）
 */

if (!defined('ABSPATH')) exit;

define('HIKOSACHI_PRIVACY_URL', 'https://hikosachi.com/privacy.php');
define('HIKOSACHI_TERMS_URL', 'https://hikosachi.com/terms.php');

add_action('admin_menu', function() {
    add_options_page(
        __('Hikosachi Protector', 'hikosachi-protector'),
        __('Hikosachi', 'hikosachi-protector'),
        'manage_options',
        'hikosachi-settings',
        'hikosachi_render_settings'
    );
});

add_filter('plugin_action_links_' . plugin_basename(HIKOSACHI_PROTECTOR_FILE), function($links) {
    $url = admin_url('options-general.php?page=hikosachi-settings');
    array_unshift($links, '<a href="' . esc_url($url) . '">' . esc_html__('Settings', 'hikosachi-protector') . '</a>');
    return $links;
});

add_action('admin_init', function() {
    register_setting('hikosachi_options_group', 'hikosachi_token', ['sanitize_callback' => 'hikosachi_sanitize_token']);
    register_setting('hikosachi_options_group', 'hikosachi_options', ['sanitize_callback' => 'hikosachi_sanitize_options']);
});

function hikosachi_sanitize_token($value) {
    return preg_replace('/[^A-Za-z0-9_\-]/', '', sanitize_text_field((string)$value));
}

/**
 * 設定の保存時の確認。知っている項目だけを残す。
 * 国の制限を有効にするときは、範囲を取得できて、かつ今の管理者の IP が通る（日本と判定される・許可 IP にある）
 * ことを確かめる。通らなければ有効にしない（保存した瞬間に自分を締め出さないため）。
 */
function hikosachi_sanitize_options($input) {
    if (!is_array($input)) return [];

    $output = [];
    foreach (['free_mode', 'show_badge', 'vuln_alert', 'integrity', 'integrity_share'] as $key) {
        if (!empty($input[$key])) $output[$key] = 1;
    }
    $output['badge_position'] = (isset($input['badge_position']) && $input['badge_position'] === 'left') ? 'left' : 'right';

    // 許可する IP：IP または CIDR として正しい行だけ残す（最大 100 行）
    $allow = [];
    foreach (preg_split('/\r?\n/', isset($input['jp_allow_ips']) ? (string)$input['jp_allow_ips'] : '') as $line) {
        $line = trim(sanitize_text_field($line));
        if ($line === '') continue;
        $parts = explode('/', $line, 2);
        $bin = @inet_pton($parts[0]);
        if ($bin === false) continue;
        if (isset($parts[1]) && (!ctype_digit($parts[1]) || (int)$parts[1] > strlen($bin) * 8)) continue;
        $allow[] = $line;
        if (count($allow) >= 100) break;
    }
    $output['jp_allow_ips'] = implode("\n", $allow);

    if (empty($input['jp_only'])) {
        return $output;
    }
    $token = get_option('hikosachi_token', '');
    // 同じフォームで API キーも保存される。キーを今回入れた場合はそちらで取得する
    // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Runs inside the Settings API, after options.php has verified the nonce.
    if (isset($_POST['hikosachi_token'])) $token = hikosachi_sanitize_token(sanitize_text_field(wp_unslash($_POST['hikosachi_token'])));
    $client = new Hikosachi_Client($token);

    $ranges = get_option(Hikosachi_Client::COUNTRY_RANGES_KEY, []);
    $status = empty($ranges['v4']) ? $client->fetch_country_ranges() : 'ok';
    $error = '';
    if ($status === 'forbidden') {
        $error = __('This feature is available on the Professional plan or higher. Please check your API key.', 'hikosachi-protector');
    } elseif ($status === 'error') {
        $error = __('The IP ranges for Japan could not be downloaded. Please wait a while and save again.', 'hikosachi-protector');
    } else {
        $ip = $client->get_client_ip();
        if (!$client->is_country_access_allowed($ip, $output['jp_allow_ips'])) {
            /* translators: %s: the administrator's current IP address */
            $error = sprintf(__('Your current IP address (%s) is not recognized as Japanese, so enabling this would lock you out of the dashboard. Add this IP address to "IP addresses allowed from outside Japan" first.', 'hikosachi-protector'), $ip);
        }
    }
    if ($error !== '') {
        /* translators: %s: the reason */
        add_settings_error('hikosachi_options', 'hikosachi_jp_only', sprintf(__('"Allow the dashboard and login only from Japan" could not be enabled: %s', 'hikosachi-protector'), $error));
    } else {
        $output['jp_only'] = 1;
    }
    return $output;
}

/** サーバーが返すプラン（users.plan）の表示名。hikosachi.com の lib/PlanLimits.php と同じ */
function hikosachi_plan_label($plan) {
    $labels = [
        'free'         => __('Free (API key registered)', 'hikosachi-protector'),
        'professional' => __('Professional', 'hikosachi-protector'),
        'agency'       => __('Agency 10', 'hikosachi-protector'),
        'agency20'     => __('Agency 20', 'hikosachi-protector'),
        'agency50'     => __('Agency 50', 'hikosachi-protector'),
    ];
    if ($plan === '') return __('API key applied', 'hikosachi-protector');
    return isset($labels[$plan]) ? $labels[$plan] : $plan;
}

/** 管理画面の時刻表示。サイトのタイムゾーン名を添える（未設定の UTC だと日本時間より 9 時間前に見え、更新されていないと誤解されるため。v3.5.2〜） */
function hikosachi_timezone_label() {
    $tz = wp_timezone_string();
    if ($tz === 'Asia/Tokyo') return __('Japan time', 'hikosachi-protector');
    if ($tz === 'UTC' || $tz === '+00:00') return 'UTC';
    return $tz;
}

function hikosachi_format_time($timestamp) {
    return wp_date('Y-m-d H:i:s', $timestamp) . ' (' . hikosachi_timezone_label() . ')';
}

/** fetch_blocklist() の失敗理由ごとの案内（HTML。表示は wp_kses_post() を通す） */
function hikosachi_fetch_status_message($status) {
    switch ($status) {
        case 'site_limit':
            return sprintf(
                /* translators: %s: link to the member page */
                esc_html__('The blocklist is not delivered to this site because your plan has reached its site limit. Remove unused sites in %s or consider changing your plan.', 'hikosachi-protector'),
                '<a href="https://hikosachi.com/my/sites.php" target="_blank" rel="noopener">' . esc_html__('the "Sites" section of your member page', 'hikosachi-protector') . '</a>'
            );
        case 'invalid_key':
            return sprintf(
                /* translators: %s: link to the member page */
                esc_html__('The API key is invalid or your subscription has ended. Please check your key on %s.', 'hikosachi-protector'),
                '<a href="https://hikosachi.com/my/" target="_blank" rel="noopener">' . esc_html__('your member page', 'hikosachi-protector') . '</a>'
            );
        case 'rate_limit':
            return esc_html__('The daily download limit was exceeded. Downloads resume automatically tomorrow.', 'hikosachi-protector');
        case 'blocked':
            // v3.8.0〜：hikosachi.com の API より手前（サーバーのホスティング会社・WAF 等）で 403 になった。IPv4 でのやり直しも失敗
            return esc_html__('The connection to hikosachi.com was refused by a firewall before it reached the service (this is not a problem with your API key). It will retry automatically. If this continues, please contact Hikosachi support.', 'hikosachi-protector');
        default:
            return esc_html__('Could not connect to hikosachi.com. It will retry automatically. If this continues, please check the network settings of your server.', 'hikosachi-protector');
    }
}

// === お知らせ ===
// ・まだ使い始めていない（API キーも無料の公開リストもない）サイトに、プラグイン一覧とダッシュボードで設定を案内する
// ・API キーを入れているのに「脆弱性のお知らせ」が未設定のサイトに案内する
// どちらも「今後表示しない」で消せて、設定すれば自然に消える（WordPress.org の規約 11）。
add_action('admin_init', function() {
    if (!isset($_GET['hikosachi_dismiss']) || !current_user_can('manage_options')) return;
    check_admin_referer('hikosachi_dismiss_notice');
    $notice = sanitize_key(wp_unslash($_GET['hikosachi_dismiss']));
    if ($notice === 'integrity') {
        // ファイルと管理者の確認：閉じた時点の結果を覚え、内容が変わったらまた出す
        update_option(HIKOSACHI_INTEGRITY_DISMISSED, hikosachi_integrity_signature(get_option(HIKOSACHI_INTEGRITY_RESULT)), false);
    } elseif (in_array($notice, ['setup', 'vuln', 'plans'], true)) {
        update_option('hikosachi_' . $notice . '_notice_dismissed', 1, false);
    }
    wp_safe_redirect(remove_query_arg(['hikosachi_dismiss', '_wpnonce']));
    exit;
});

add_action('admin_notices', function() {
    $screen = function_exists('get_current_screen') ? get_current_screen() : null;
    if (!$screen || !in_array($screen->id, ['dashboard', 'plugins'], true)) return;
    if (!current_user_can('manage_options')) return;
    $settings = admin_url('options-general.php?page=hikosachi-settings');

    if (!hikosachi_service_enabled()) {
        if (get_option('hikosachi_setup_notice_dismissed')) return;
        hikosachi_print_notice(
            __('Hikosachi Protector is not blocking anything yet.', 'hikosachi-protector'),
            __('Enter your API key, or choose to use the free public blocklist, to start protection.', 'hikosachi-protector'),
            $settings,
            __('Open settings', 'hikosachi-protector'),
            'setup'
        );
        return;
    }
    if (get_option('hikosachi_token', '') === '' || hikosachi_vuln_alert_enabled() || get_option('hikosachi_vuln_notice_dismissed')) return;
    hikosachi_print_notice(
        __('Hikosachi: vulnerability alerts are available.', 'hikosachi-protector'),
        __('When a vulnerability is found in one of your plugins or themes, we notify you by email and on your member page.', 'hikosachi-protector'),
        $settings,
        __('Enable in settings', 'hikosachi-protector'),
        'vuln'
    );
});

function hikosachi_print_notice($title, $text, $url, $label, $key) {
    $dismiss = wp_nonce_url(add_query_arg('hikosachi_dismiss', $key), 'hikosachi_dismiss_notice');
    printf(
        '<div class="notice notice-info"><p><strong>%1$s</strong> %2$s <a href="%3$s">%4$s</a> &nbsp; <a href="%5$s">%6$s</a></p></div>',
        esc_html($title),
        esc_html($text),
        esc_url($url),
        esc_html($label),
        esc_url($dismiss),
        esc_html__('Dismiss', 'hikosachi-protector')
    );
}

// === 設定ページ ===
function hikosachi_render_settings() {
    if (!current_user_can('manage_options')) return;

    $notice = '';
    $recheck = null;
    if (isset($_POST['hikosachi_force_update']) && check_admin_referer('hikosachi_update_action')) {
        $notice = hikosachi_run_manual_update();
    } elseif (isset($_POST['hikosachi_cron_recheck']) && check_admin_referer('hikosachi_cron_recheck_action')) {
        $recheck = hikosachi_cron_recheck();
        $notice = hikosachi_cron_recheck_notice($recheck);
    } elseif (hikosachi_service_enabled() && !get_option(Hikosachi_Client::FETCH_STATUS_KEY)) {
        // 使い始めた直後（保存した直後）は 1 回取りに行き、すぐに状況が分かるようにする
        $notice = hikosachi_run_manual_update();
    }

    $enabled = hikosachi_service_enabled();
    $last_update = get_option(Hikosachi_Client::UPDATE_TIME_KEY);
    $blocked_ips = get_option(Hikosachi_Client::CACHE_KEY, []);
    $blocked_ips = is_array($blocked_ips) ? $blocked_ips : [];
    $current_token = (string)get_option('hikosachi_token', '');
    $options = get_option('hikosachi_options', []);
    $options = is_array($options) ? $options : [];
    $fetch_status = get_option(Hikosachi_Client::FETCH_STATUS_KEY, []);
    $fetch_status = is_array($fetch_status) ? $fetch_status : [];

    $next_cron = wp_next_scheduled(Hikosachi_Client::CRON_HOOK);
    // 予定の時刻を 1 時間以上過ぎても実行されていない＝WP-Cron が動いていない
    $cron_stalled = $enabled && $next_cron && $next_cron < time() - HOUR_IN_SECONDS;
    // WP-Cron は止まっていても、予備の更新（訪問時に 2 時間ごと）で取れている。「予定を過ぎています」と出すと、更新が止まっているように見える
    $fallback_working = $cron_stalled && $last_update && (int)$last_update >= time() - HIKOSACHI_FALLBACK_INTERVAL - HOUR_IN_SECONDS;
    ?>
    <div class="wrap">
        <h1><?php echo esc_html(sprintf(
            /* translators: %s: plugin version */
            __('Hikosachi Protector (v%s)', 'hikosachi-protector'),
            HIKOSACHI_PROTECTOR_VERSION
        )); ?></h1>
        <?php echo wp_kses_post($notice); ?>

        <div class="card" style="max-width: 640px; padding: 20px; margin-top: 20px;">
            <h2><?php esc_html_e('Status', 'hikosachi-protector'); ?></h2>
            <?php if (!$enabled): ?>
                <p><strong><?php esc_html_e('Protection has not started yet.', 'hikosachi-protector'); ?></strong></p>
                <p><?php esc_html_e('Enter your API key below, or check "Use the free public blocklist", and save. Until then this plugin does not connect to hikosachi.com.', 'hikosachi-protector'); ?></p>
            <?php else: ?>
                <p>
                    <?php esc_html_e('Blocked IP addresses:', 'hikosachi-protector'); ?>
                    <strong style="color: #d63638; font-size: 1.6em;"><?php echo esc_html(number_format_i18n(count($blocked_ips))); ?></strong>
                </p>
                <p>
                    <?php esc_html_e('Plan:', 'hikosachi-protector'); ?>
                    <?php if ($current_token !== ''): ?>
                        <span style="background:#e8f5e9; color:#2e7d32; padding:2px 6px; border-radius:4px; font-weight:bold;"><?php echo esc_html(hikosachi_plan_label(isset($fetch_status['plan']) ? (string)$fetch_status['plan'] : '')); ?></span>
                    <?php else: ?>
                        <span style="background:#eee; color:#666; padding:2px 6px; border-radius:4px;"><?php esc_html_e('Free (public blocklist only)', 'hikosachi-protector'); ?></span>
                    <?php endif; ?>
                </p>
                <?php if (!empty($fetch_status['status']) && $fetch_status['status'] !== 'ok'): ?>
                    <div style="background:#fcf0f1; border-left:4px solid #d63638; padding:8px 12px; margin:10px 0;">
                        <strong><?php esc_html_e('The last blocklist download failed', 'hikosachi-protector'); ?></strong>
                        (<?php echo esc_html(hikosachi_format_time((int)$fetch_status['at'])); ?>)<br>
                        <?php echo wp_kses_post(hikosachi_fetch_status_message((string)$fetch_status['status'])); ?>
                    </div>
                <?php endif; ?>
                <p style="color:#666; font-size:0.9em;">
                    <?php esc_html_e('Last sync:', 'hikosachi-protector'); ?>
                    <?php echo $last_update ? esc_html(hikosachi_format_time((int)$last_update)) : esc_html__('Not synced yet', 'hikosachi-protector'); ?>
                </p>
                <p style="color:#999; font-size:0.85em;">
                    <?php esc_html_e('Next automatic update:', 'hikosachi-protector'); ?>
                    <?php if ($fallback_working): ?>
                        <?php esc_html_e('Updated every 2 hours when the site is visited (WP-Cron is not running)', 'hikosachi-protector'); ?>
                    <?php else: ?>
                        <?php echo $next_cron ? esc_html(hikosachi_format_time($next_cron)) : esc_html__('Not scheduled (please reload this page)', 'hikosachi-protector'); ?>
                        <?php if ($cron_stalled) esc_html_e('(overdue)', 'hikosachi-protector'); ?>
                    <?php endif; ?>
                </p>
                <?php if (hikosachi_timezone_label() === 'UTC'): ?>
                    <p style="color:#888; font-size:0.85em;"><?php esc_html_e('Times are shown in UTC because the site time zone is UTC. You can change it in Settings > General.', 'hikosachi-protector'); ?></p>
                <?php endif; ?>
                <?php // 再確認で届くようになった直後は、予約処理が裏で動き始めたところなので、止まっている前提の案内は出さない ?>
                <?php if ($cron_stalled && !($recheck && $recheck['cause'] === 'reachable')) hikosachi_render_cron_cause(); ?>

                <hr style="margin: 15px 0; border: 0; border-top: 1px solid #eee;">
                <form method="post" style="display:inline;">
                    <?php wp_nonce_field('hikosachi_update_action'); ?>
                    <input type="hidden" name="hikosachi_force_update" value="1">
                    <button type="submit" class="button button-secondary"><?php esc_html_e('Update the blocklist now', 'hikosachi-protector'); ?></button>
                </form>
                <p class="description" style="margin-top:5px;"><?php esc_html_e('The blocklist is normally updated automatically every hour.', 'hikosachi-protector'); ?></p>
            <?php endif; ?>
        </div>

        <?php hikosachi_render_plan_card($enabled, $current_token, $fetch_status); ?>
        <?php hikosachi_render_integrity_card(); ?>

        <form method="post" action="options.php" style="margin-top: 20px;">
            <?php settings_fields('hikosachi_options_group'); ?>
            <table class="form-table" role="presentation">
                <?php hikosachi_render_connection_rows($current_token, $options); ?>
                <?php hikosachi_render_badge_row($options); ?>
                <?php hikosachi_render_vuln_row($current_token, $options); ?>
                <?php hikosachi_render_country_row($current_token, $options); ?>
                <?php hikosachi_render_integrity_row($options); ?>
            </table>
            <?php submit_button(); ?>
        </form>
    </div>
    <?php
}

/**
 * 無料で使っているサイトに、有料プランで増えることを設定画面の中だけで案内する（Issue #50）。
 * 「今後表示しない」で消せる。他の画面には出さない（WordPress.org の規約 11）
 */
function hikosachi_render_plan_card($enabled, $current_token, $fetch_status) {
    if (!$enabled || get_option('hikosachi_plans_notice_dismissed')) return;
    $plan = isset($fetch_status['plan']) ? (string)$fetch_status['plan'] : '';
    if ($current_token !== '' && $plan !== 'free') return;
    $dismiss = wp_nonce_url(add_query_arg('hikosachi_dismiss', 'plans'), 'hikosachi_dismiss_notice');
    ?>
    <div class="card" style="max-width: 640px; padding: 12px 20px; margin-top: 20px;">
        <h2><?php esc_html_e('What the Professional plan adds', 'hikosachi-protector'); ?></h2>
        <ul style="list-style: disc; padding-left: 20px;">
            <li><?php esc_html_e('The full blocklist, including attack sources detected by the Hikosachi network, updated every hour', 'hikosachi-protector'); ?></li>
            <li><?php esc_html_e('Vulnerability alerts for the plugins and themes you use, by email and on your member page', 'hikosachi-protector'); ?></li>
            <li><?php esc_html_e('Restricting the dashboard and login page to access from Japan', 'hikosachi-protector'); ?></li>
        </ul>
        <p>
            <a href="<?php echo esc_url('https://hikosachi.com/#plan-comparison'); ?>" target="_blank" rel="noopener"><?php esc_html_e('See plans and prices', 'hikosachi-protector'); ?></a>
            &nbsp; <a href="<?php echo esc_url($dismiss); ?>" style="color:#787c82;"><?php esc_html_e('Dismiss', 'hikosachi-protector'); ?></a>
        </p>
    </div>
    <?php
}

/** 「今すぐ更新」。結果のお知らせ（HTML）を返す */
function hikosachi_run_manual_update() {
    if (!hikosachi_service_enabled()) return '';
    $client = new Hikosachi_Client(get_option('hikosachi_token', ''));
    $count = $client->fetch_blocklist();
    if ($count !== false) {
        return '<div class="notice notice-success is-dismissible"><p>' . esc_html(sprintf(
            /* translators: %s: number of IP addresses */
            __('The blocklist has been updated. %s malicious IP addresses are now blocked.', 'hikosachi-protector'),
            number_format_i18n($count)
        )) . '</p></div>';
    }
    $failed = get_option(Hikosachi_Client::FETCH_STATUS_KEY, []);
    return '<div class="notice notice-error is-dismissible"><p>' . esc_html__('The update failed.', 'hikosachi-protector') . ' '
        . hikosachi_fetch_status_message(isset($failed['status']) ? (string)$failed['status'] : 'error') . '</p></div>';
}

function hikosachi_render_cron_cause() {
    $cause = hikosachi_diagnose_cron();
    $message = hikosachi_cron_cause_message($cause);
    // 認証で止まっているだけなら、認証が攻撃も止めているので注意の色にしない
    $box = $cause['cause'] === 'auth' ? 'background:#f0f6fc; border-left:4px solid #72aee6;' : 'background:#fcf9e8; border-left:4px solid #dba617;';
    ?>
    <div style="<?php echo esc_attr($box); ?> padding:8px 12px; margin:10px 0;">
        <strong><?php echo esc_html($message['title']); ?></strong>
        <?php foreach ($message['body'] as $paragraph): ?>
            <br><?php echo esc_html($paragraph); ?>
        <?php endforeach; ?>
        <?php if ($cause['code']): ?>
            <br><span style="color:#888; font-size:0.85em;"><?php echo esc_html(sprintf(
                /* translators: %d: HTTP status code */
                __('(Request from this site to wp-cron.php: HTTP %d)', 'hikosachi-protector'),
                (int)$cause['code']
            )); ?></span>
        <?php endif; ?>
        <?php if ($cause['cause'] === 'auth') hikosachi_render_cron_auth_help(); ?>
        <?php if (!in_array($cause['cause'], ['disabled', 'alternate'], true)): ?>
            <form method="post" style="margin-top:10px;">
                <?php wp_nonce_field('hikosachi_cron_recheck_action'); ?>
                <input type="hidden" name="hikosachi_cron_recheck" value="1">
                <button type="submit" class="button button-secondary"><?php esc_html_e('Check again', 'hikosachi-protector'); ?></button>
            </form>
        <?php endif; ?>
    </div>
    <?php
}

/**
 * 認証（Basic 認証など）で WP-Cron が止まっているときの直し方（v3.9.1〜）。
 * .htaccess は自動で書き換えない（認証の設定場所がプラグインから分からない・書き方が合わないとサイト全体が 500 になる・
 * お客様が意図してかけた認証に勝手に穴を開けない）。追記する内容を出して、コピーしてもらう。
 */
function hikosachi_render_cron_auth_help() {
    ?>
    <details style="margin-top:10px;">
        <summary style="cursor:pointer;"><strong><?php esc_html_e('How to fix it', 'hikosachi-protector'); ?></strong></summary>
        <p><strong><?php esc_html_e('Option 1: Exclude wp-cron.php from the authentication', 'hikosachi-protector'); ?></strong><br>
            <?php esc_html_e('For Apache 2.4 or LiteSpeed, add the following lines to the .htaccess file where the authentication is configured. If the authentication is set in a parent directory, in the server configuration, or in the hosting control panel, add them in the same place (or ask your hosting provider).', 'hikosachi-protector'); ?></p>
        <textarea id="hikosachi-cron-htaccess" class="large-text code" rows="5" readonly><?php echo esc_textarea(hikosachi_cron_htaccess_snippet()); ?></textarea>
        <p><button type="button" class="button" data-hikosachi-copy="hikosachi-cron-htaccess" data-hikosachi-copied="<?php esc_attr_e('Copied', 'hikosachi-protector'); ?>" data-hikosachi-failed="<?php esc_attr_e('Could not copy. Select the text and copy it.', 'hikosachi-protector'); ?>"><?php esc_html_e('Copy', 'hikosachi-protector'); ?></button></p>
        <p class="description"><?php esc_html_e('Only wp-cron.php can then be accessed without authentication. It runs only due scheduled tasks and shows nothing, but it does reveal that the site runs WordPress. If that is a concern, use Option 2.', 'hikosachi-protector'); ?></p>
        <p><strong><?php esc_html_e('Option 2: Run WP-Cron from a server cron job', 'hikosachi-protector'); ?></strong><br>
            <?php esc_html_e('Register a cron job like the following in your hosting control panel. The path to php differs by server. Running it this way does not go through the web server, so the authentication does not need to be changed.', 'hikosachi-protector'); ?></p>
        <textarea id="hikosachi-cron-command" class="large-text code" rows="2" readonly><?php echo esc_textarea(hikosachi_cron_server_command()); ?></textarea>
        <p><button type="button" class="button" data-hikosachi-copy="hikosachi-cron-command" data-hikosachi-copied="<?php esc_attr_e('Copied', 'hikosachi-protector'); ?>" data-hikosachi-failed="<?php esc_attr_e('Could not copy. Select the text and copy it.', 'hikosachi-protector'); ?>"><?php esc_html_e('Copy', 'hikosachi-protector'); ?></button></p>
        <p class="description"><?php esc_html_e('After that, you can also add define( \'DISABLE_WP_CRON\', true ); to wp-config.php so that WordPress stops trying to call wp-cron.php on page views.', 'hikosachi-protector'); ?></p>
        <p><?php esc_html_e('After Option 1, click "Check again". After Option 2, wait until the cron job has run and reload this page; this message disappears once the scheduled tasks are running.', 'hikosachi-protector'); ?></p>
    </details>
    <?php
}

/** 「もう一度確かめる」の結果のお知らせ（HTML） */
function hikosachi_cron_recheck_notice($result) {
    if ($result['cause'] === 'reachable') {
        return '<div class="notice notice-success is-dismissible"><p>' . esc_html__('wp-cron.php can now be reached. The pending scheduled tasks have been started. Reload this page in a minute to see the result.', 'hikosachi-protector') . '</p></div>';
    }
    $text = __('Checked again. The problem has not been resolved yet.', 'hikosachi-protector');
    if ($result['code']) {
        $text .= ' ' . sprintf(
            /* translators: %d: HTTP status code */
            __('(Request from this site to wp-cron.php: HTTP %d)', 'hikosachi-protector'),
            (int)$result['code']
        );
    }
    return '<div class="notice notice-warning is-dismissible"><p>' . esc_html($text) . '</p></div>';
}

// 設定画面だけで「コピー」ボタンのスクリプトを読み込む
add_action('admin_enqueue_scripts', function($hook) {
    if ($hook !== 'settings_page_hikosachi-settings') return;
    wp_enqueue_script('hikosachi-admin', plugins_url('assets/js/admin.js', HIKOSACHI_PROTECTOR_FILE), [], HIKOSACHI_PROTECTOR_VERSION, true);
});

/** 接続の設定：API キーと「無料の公開リストを使う」。どちらも、ここで選ぶまで外部へは通信しない */
function hikosachi_render_connection_rows($current_token, $options) {
    ?>
    <tr>
        <th scope="row"><label for="hikosachi_token"><?php esc_html_e('API key', 'hikosachi-protector'); ?></label></th>
        <td>
            <input type="text" id="hikosachi_token" name="hikosachi_token" value="<?php echo esc_attr($current_token); ?>" class="regular-text" autocomplete="off" />
            <p class="description">
                <?php echo wp_kses_post(sprintf(
                    /* translators: %s: link to the member page */
                    __('If you have a Hikosachi subscription, enter the API key issued on %s.', 'hikosachi-protector'),
                    '<a href="https://hikosachi.com/my/" target="_blank" rel="noopener">' . esc_html__('your member page', 'hikosachi-protector') . '</a>'
                )); ?>
            </p>
        </td>
    </tr>
    <tr>
        <th scope="row"><?php esc_html_e('Free public blocklist', 'hikosachi-protector'); ?></th>
        <td>
            <label for="hikosachi_free_mode">
                <input type="checkbox" id="hikosachi_free_mode" name="hikosachi_options[free_mode]" value="1" <?php checked(!empty($options['free_mode'])); ?>>
                <?php esc_html_e('Use the free public blocklist without an API key', 'hikosachi-protector'); ?>
            </label>
        </td>
    </tr>
    <tr>
        <th scope="row"><?php esc_html_e('Data sent to Hikosachi', 'hikosachi-protector'); ?></th>
        <td>
            <p class="description">
                <?php esc_html_e('When an API key is entered or the free public blocklist is enabled, this site downloads the blocklist from hikosachi.com every hour. Each request includes the site URL, which is used to count the sites on your plan.', 'hikosachi-protector'); ?><br>
                <?php esc_html_e('With an API key, the plugin also reports attacks it detects (failed logins, XML-RPC access, executable file uploads, access from blocked IP addresses) to hikosachi.com: the attacker IP address, attack type, requested URL, and user agent. Reported IP addresses may be shared with other users as part of the blocklist.', 'hikosachi-protector'); ?><br>
                <?php echo wp_kses_post(sprintf(
                    /* translators: 1: privacy policy link, 2: terms of service link */
                    __('See the %1$s and %2$s.', 'hikosachi-protector'),
                    '<a href="' . esc_url(HIKOSACHI_PRIVACY_URL) . '" target="_blank" rel="noopener">' . esc_html__('privacy policy', 'hikosachi-protector') . '</a>',
                    '<a href="' . esc_url(HIKOSACHI_TERMS_URL) . '" target="_blank" rel="noopener">' . esc_html__('terms of service', 'hikosachi-protector') . '</a>'
                )); ?>
            </p>
        </td>
    </tr>
    <?php
}

/**
 * ファイルと管理者の確認（hikosachi-integrity.php）。API キーなしでも使える。
 * 件数を送るのは、下の「確認結果の件数を Hikosachi に送る」を選んだときだけ（v3.9.0〜。API キーと脆弱性のお知らせが必要）
 */
function hikosachi_render_integrity_row($options) {
    ?>
    <tr>
        <th scope="row"><?php esc_html_e('File and administrator check', 'hikosachi-protector'); ?></th>
        <td>
            <label for="hikosachi_integrity">
                <input type="checkbox" id="hikosachi_integrity" name="hikosachi_options[integrity]" value="1" <?php checked(!empty($options['integrity'])); ?>>
                <?php esc_html_e('Check once a day for changed WordPress files, executable files in uploads, and new administrators', 'hikosachi-protector'); ?>
            </label>
            <p class="description"><?php esc_html_e('WordPress files are compared with the official checksums downloaded from api.wordpress.org. The results stay on this site unless you choose to send the counts below. Nothing is deleted or blocked.', 'hikosachi-protector'); ?></p>
            <?php $share_ready = get_option('hikosachi_token', '') !== '' && !empty($options['vuln_alert']); ?>
            <p style="margin-top:10px;">
                <label for="hikosachi_integrity_share">
                    <input type="checkbox" id="hikosachi_integrity_share" name="hikosachi_options[integrity_share]" value="1" <?php checked(!empty($options['integrity_share'])); ?> <?php disabled(!$share_ready); ?>>
                    <?php esc_html_e('Send the counts to Hikosachi to include them in the monthly report', 'hikosachi-protector'); ?>
                </label>
            </p>
            <p class="description">
                <?php esc_html_e('Only numbers are sent, together with the vulnerability alerts: changed, missing, and unknown WordPress files, executable files in uploads, and the number of administrators and how it changed. File names and user names are not sent.', 'hikosachi-protector'); ?>
                <?php if (!$share_ready): ?><br><span style="color:#d63638;"><?php esc_html_e('An API key and "Vulnerability alerts" are required.', 'hikosachi-protector'); ?></span><?php endif; ?>
            </p>
        </td>
    </tr>
    <?php
}

/** サイトシール。WordPress.org の規約 10 により、表示は利用者が選んだときだけ（初期値は表示しない） */
function hikosachi_render_badge_row($options) {
    ?>
    <tr>
        <th scope="row"><?php esc_html_e('Site badge', 'hikosachi-protector'); ?></th>
        <td>
            <label for="hikosachi_show_badge">
                <input type="checkbox" id="hikosachi_show_badge" name="hikosachi_options[show_badge]" value="1" <?php checked(!empty($options['show_badge'])); ?>>
                <?php esc_html_e('Show a small "Protected by Hikosachi" badge (with a link to hikosachi.com) at the bottom of your site', 'hikosachi-protector'); ?>
            </label>
            <p class="description"><?php esc_html_e('Optional. Showing the badge helps more site owners learn about the shared defense network.', 'hikosachi-protector'); ?></p>
            <fieldset style="margin-top:10px;">
                <legend class="screen-reader-text"><?php esc_html_e('Badge position', 'hikosachi-protector'); ?></legend>
                <label style="margin-right:15px;">
                    <input type="radio" name="hikosachi_options[badge_position]" value="right" <?php checked(empty($options['badge_position']) || $options['badge_position'] === 'right'); ?>>
                    <?php esc_html_e('Bottom right', 'hikosachi-protector'); ?>
                </label>
                <label>
                    <input type="radio" name="hikosachi_options[badge_position]" value="left" <?php checked(!empty($options['badge_position']) && $options['badge_position'] === 'left'); ?>>
                    <?php esc_html_e('Bottom left', 'hikosachi-protector'); ?>
                </label>
            </fieldset>
        </td>
    </tr>
    <?php
}

function hikosachi_render_vuln_row($current_token, $options) {
    $inventory_last = get_option(Hikosachi_Client::INVENTORY_TIME_KEY);
    ?>
    <tr>
        <th scope="row"><?php esc_html_e('Vulnerability alerts', 'hikosachi-protector'); ?></th>
        <td>
            <label for="hikosachi_vuln_alert">
                <input type="checkbox" id="hikosachi_vuln_alert" name="hikosachi_options[vuln_alert]" value="1" <?php checked(!empty($options['vuln_alert'])); ?> <?php disabled($current_token === ''); ?>>
                <?php esc_html_e('Notify me when a vulnerability is found in my plugins or themes', 'hikosachi-protector'); ?>
            </label>
            <p class="description" style="margin-top:5px;">
                <?php esc_html_e('When enabled, the names and versions of installed plugins and themes, the WordPress and PHP versions, and the site URL are sent to Hikosachi once a day and right after updates, and checked against a vulnerability database. No information about visitors or members is sent.', 'hikosachi-protector'); ?><br>
                <?php esc_html_e('If your site is affected, we notify you at your registered email address and on your member page.', 'hikosachi-protector'); ?>
                <?php if ($current_token === ''): ?><br><span style="color:#d63638;"><?php esc_html_e('An API key is required.', 'hikosachi-protector'); ?></span><?php endif; ?>
            </p>
            <?php if (!empty($options['vuln_alert'])): ?>
                <p style="color:#666; font-size:0.9em;">
                    <?php esc_html_e('Last sent:', 'hikosachi-protector'); ?>
                    <?php echo $inventory_last ? esc_html(hikosachi_format_time((int)$inventory_last)) : esc_html__('Not sent yet (will be sent within a few minutes)', 'hikosachi-protector'); ?>
                </p>
            <?php endif; ?>
        </td>
    </tr>
    <?php
}

function hikosachi_render_country_row($current_token, $options) {
    $client = new Hikosachi_Client($current_token);
    $ranges = get_option(Hikosachi_Client::COUNTRY_RANGES_KEY, []);
    $my_ip = $client->get_client_ip();
    $my_is_jp = $my_ip !== '' ? $client->is_japan_ip($my_ip) : null;
    ?>
    <tr>
        <th scope="row"><?php esc_html_e('Country restriction', 'hikosachi-protector'); ?></th>
        <td>
            <label for="hikosachi_jp_only">
                <input type="checkbox" id="hikosachi_jp_only" name="hikosachi_options[jp_only]" value="1" <?php checked(!empty($options['jp_only'])); ?> <?php disabled($current_token === ''); ?>>
                <?php esc_html_e('Allow the dashboard and login only from Japan', 'hikosachi-protector'); ?>
            </label>
            <p class="description" style="margin-top:5px;">
                <?php esc_html_e('Requests to the dashboard (wp-admin) and the login page (wp-login.php) from IP addresses outside Japan are refused (403). The public site, search engines, contact forms, and payment integrations (admin-ajax.php and the REST API) are not affected.', 'hikosachi-protector'); ?><br>
                <?php esc_html_e('Japanese IP addresses are identified from the allocation records published by APNIC. Business trips abroad, VPNs, iCloud Private Relay, and overseas cloud servers are not recognized as Japan, so add those IP addresses below.', 'hikosachi-protector'); ?><br>
                <?php echo wp_kses_post(sprintf(
                    /* translators: %s: PHP code */
                    __('If you are ever locked out, add %s to wp-config.php to stop the restriction.', 'hikosachi-protector'),
                    "<code>define('HIKOSACHI_DISABLE_COUNTRY_LIMIT', true);</code>"
                )); ?>
                <?php if ($current_token === ''): ?><br><span style="color:#d63638;"><?php esc_html_e('An API key (Professional plan or higher) is required.', 'hikosachi-protector'); ?></span><?php endif; ?>
            </p>
            <p style="margin-top:10px;">
                <?php esc_html_e('Your current IP address:', 'hikosachi-protector'); ?>
                <code><?php echo $my_ip !== '' ? esc_html($my_ip) : esc_html__('unavailable', 'hikosachi-protector'); ?></code>
                <?php if ($my_is_jp === true): ?>
                    <span style="color:#2e7d32;"><?php esc_html_e('recognized as Japan', 'hikosachi-protector'); ?></span>
                <?php elseif ($my_is_jp === false): ?>
                    <span style="color:#d63638;"><?php esc_html_e('recognized as outside Japan', 'hikosachi-protector'); ?></span>
                <?php endif; ?>
            </p>
            <?php if (defined('HIKOSACHI_DISABLE_COUNTRY_LIMIT') && HIKOSACHI_DISABLE_COUNTRY_LIMIT): ?>
                <p style="color:#d63638;"><?php esc_html_e('The country restriction is stopped by HIKOSACHI_DISABLE_COUNTRY_LIMIT in wp-config.php.', 'hikosachi-protector'); ?></p>
            <?php endif; ?>
            <?php if (!empty($ranges['v4'])): ?>
                <p style="color:#666; font-size:0.9em;"><?php echo esc_html(sprintf(
                    /* translators: 1: number of IPv4 ranges, 2: number of IPv6 ranges, 3: date and time */
                    __('IP ranges for Japan: %1$s IPv4 / %2$s IPv6 (last downloaded: %3$s)', 'hikosachi-protector'),
                    number_format_i18n(count($ranges['v4'])),
                    number_format_i18n(isset($ranges['v6']) ? count($ranges['v6']) : 0),
                    !empty($ranges['fetched_at']) ? hikosachi_format_time((int)$ranges['fetched_at']) : '-'
                )); ?></p>
            <?php endif; ?>
            <div style="margin-top:10px;">
                <label for="hikosachi_jp_allow_ips" style="font-weight:600;"><?php esc_html_e('IP addresses allowed from outside Japan', 'hikosachi-protector'); ?></label><br>
                <textarea id="hikosachi_jp_allow_ips" name="hikosachi_options[jp_allow_ips]" rows="4" class="large-text code" style="max-width:400px;" placeholder="203.0.113.10&#10;2001:db8::/48"><?php echo esc_textarea(isset($options['jp_allow_ips']) ? $options['jp_allow_ips'] : ''); ?></textarea>
                <p class="description"><?php esc_html_e('One IP address or CIDR range per line (for example, 203.0.113.0/24).', 'hikosachi-protector'); ?></p>
            </div>
        </td>
    </tr>
    <?php
}
