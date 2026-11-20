<?php
/**
 * Plugin Name:       Hikosachi Protector
 * Plugin URI:        https://hikosachi.com/
 * Description:       Blocks malicious IP addresses using Hikosachi, a threat intelligence network that shares attacks detected on participating WordPress sites.
 * Version:           3.8.0
 * Requires at least: 5.6
 * Requires PHP:      7.0
 * Author:            inexio
 * Author URI:        https://inexio.jp/
 * License:           GPLv2 or later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       hikosachi-protector
 */

if (!defined('ABSPATH')) exit;

define('HIKOSACHI_PROTECTOR_VERSION', '3.8.0');
define('HIKOSACHI_PROTECTOR_FILE', __FILE__);

require_once __DIR__ . '/hikosachi-client.php';
require_once __DIR__ . '/hikosachi-cron-diagnosis.php';
require_once __DIR__ . '/hikosachi-admin.php';
require_once __DIR__ . '/hikosachi-seal.php';
require_once __DIR__ . '/hikosachi-integrity.php';

// v3.6.1〜：同梱の日本語訳（languages/）を読み込む。
// 言語パック（wp-content/languages/plugins/）がある場合は WordPress がそちらだけを読み、同梱の訳は使わない
// （2026-11-20 に WordPress 7.1.5 で確認。言語パックに無い文言は英語になる）。同梱の訳は、言語パックが入らないサイト向けの予備。
// 同梱の訳は translate.wordpress.org で承認された訳と同じ内容に揃える（版を上げるときに同期する）。
add_action('init', function() {
    load_plugin_textdomain('hikosachi-protector', false, dirname(plugin_basename(__FILE__)) . '/languages');
}, 0);

// v3.6.0〜：WordPress.org の規約（利用者の同意なしに外部へ通信しない）に合わせ、
// API キーを入れるか「無料の公開リストを使う」を選ぶまで hikosachi.com へは一切通信しない。
// 更新は WordPress.org から配る（自前の更新確認 plugin-update-checker は削除）。
function hikosachi_service_enabled() {
    if (get_option('hikosachi_token', '') !== '') return true;
    $options = get_option('hikosachi_options', []);
    return is_array($options) && !empty($options['free_mode']);
}

// v3.5.2 以前（自社配布の版）を API キーなしで使っていたサイトは、すでに無料の公開リストを取得して遮断していた
// （利用者が使い始めた状態）。更新で黙って保護が止まらないよう、1 回だけ「無料の公開リストを使う」をオンにする。
// 新しく入れたサイトには取得の記録が無いので、利用者が選ぶまで通信しない状態のまま。
add_action('plugins_loaded', function() {
    if (get_option('hikosachi_settings_version') !== false) return;
    if (get_option('hikosachi_token', '') === '' && get_option(Hikosachi_Client::UPDATE_TIME_KEY) !== false) {
        $options = get_option('hikosachi_options', []);
        $options = is_array($options) ? $options : [];
        $options['free_mode'] = 1;
        update_option('hikosachi_options', $options);
    }
    update_option('hikosachi_settings_version', 1, false);
});

// === 1. 初期化 & 防御実行 ===
add_action('init', function() {
    $client = new Hikosachi_Client(get_option('hikosachi_token', ''));
    if (is_admin() && hikosachi_country_limit_enabled()) {
        $client->check_country_access(hikosachi_country_allow_text());
    }
    if (hikosachi_service_enabled()) {
        $client->check_and_block();
    }

    if (strpos(hikosachi_server_value('REQUEST_URI'), 'xmlrpc.php') !== false) {
        add_filter('xmlrpc_enabled', '__return_false');
        $client->send_report($client->get_client_ip(), 'xmlrpc_attack');
        hikosachi_forbidden(__('XML-RPC is disabled on this site.', 'hikosachi-protector'));
    }

    $attack_type = hikosachi_detect_upload_attack();
    if ($attack_type !== null) {
        $client->send_report($client->get_client_ip(), $attack_type);
        hikosachi_forbidden(__('This request was blocked for security reasons.', 'hikosachi-protector'));
    }
}, 1);

/**
 * 403 で止める（本文は呼び出し側で翻訳済みの文。wp_die() がキャッシュ無効のヘッダーを付ける）。
 * xmlrpc.php では wp_die() が XML-RPC 用の処理になり、init の時点ではステータスを付けないので先に付けておく。
 */
function hikosachi_forbidden($message) {
    if (!headers_sent()) status_header(403);
    wp_die(esc_html($message), esc_html__('403 Forbidden', 'hikosachi-protector'), ['response' => 403]);
}

/**
 * 任意ファイルアップロード→RCE 系の攻撃を検知する（2026-09 に The Events Calendar / Elementor Pro /
 * Forminator 等で認証不要のアップロード脆弱性が相次いだため）。該当すれば report.php の通報種別を返す。
 *
 * - 未ログイン（または購読者等の低権限ユーザー）が .php 等の実行可能ファイルをアップロードしようとするリクエスト
 *   （admin-ajax.php・REST API・フォーム経由を問わない）。正規の匿名アップロード（問い合わせフォームの添付等）で PHP ファイルは来ない。
 * - uploads 配下の PHP ファイルへのアクセス。実在しないファイル（設置済みか探るスキャン）は WordPress の
 *   404 処理を通るので検知できる。実在するファイルは Apache が直接実行し WordPress を通らないため検知できない。
 * - パストラバーサル（../ やそのエンコード）を含む URL。
 *
 * edit_posts 権限を持つログインユーザーは対象外（v3.2.0 の REST API 除外と同じ考え方）。
 * 通報種別は report.php の既存ホワイトリスト（vuln_scan / suspicious_access）を使う。
 */
function hikosachi_detect_upload_attack() {
    // is_admin() では除外しない：admin-ajax.php / admin-post.php でも true になり、今回の主な攻撃経路を見逃すため。
    // 管理画面の正規利用は下の edit_posts 判定で除外される。
    if ((defined('WP_CLI') && WP_CLI) || (defined('DOING_CRON') && DOING_CRON)) {
        return null;
    }
    if (is_user_logged_in() && current_user_can('edit_posts')) {
        return null;
    }

    $executable = '/\.(php[0-9]?|phtml|phar|pht|phps)(\.|$)/i';
    foreach (hikosachi_uploaded_file_names() as $name) {
        if (preg_match($executable, $name)) return 'suspicious_access';
    }

    $uri = hikosachi_server_value('REQUEST_URI');
    // %2e%2e%2f 等も見えるよう1回だけデコードする（二重エンコードも1段は剥がれて %2e が残るので拾える）
    $decoded = strtolower(rawurldecode($uri));
    $path = strtolower(rawurldecode((string) wp_parse_url($uri, PHP_URL_PATH)));

    if (strpos($path, '/wp-content/uploads/') !== false && preg_match('/\.(php[0-9]?|phtml|phar|pht|phps)$/', $path)) {
        return 'vuln_scan';
    }
    if (strpos($decoded, '../') !== false || strpos($decoded, '..\\') !== false || strpos($decoded, '%2e%2e') !== false) {
        return 'vuln_scan';
    }

    return null;
}

/**
 * アップロードされたファイルの元の名前（拡張子の判定だけに使う。保存・表示はしない）。
 * 複数ファイル（name[]）では name が配列になるので平坦にする。
 */
function hikosachi_uploaded_file_names() {
    // phpcs:disable WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Read-only inspection of the original file names to detect executable uploads; nothing is saved or printed. sanitize_file_name() would rewrite "shell.php.jpg" and hide the attack.
    if (empty($_FILES) || !is_array($_FILES)) return [];
    $names = [];
    foreach ($_FILES as $field) {
        if (!is_array($field) || !isset($field['name'])) continue;
        $raw = is_array($field['name']) ? $field['name'] : [$field['name']];
        array_walk_recursive($raw, function ($value) use (&$names) {
            if (is_string($value)) $names[] = preg_replace('/[\x00-\x1F\x7F]/', '', $value);
        });
    }
    // phpcs:enable
    return $names;
}

// === 2. ログイン失敗検知 ===
add_action('wp_login_failed', function() {
    $client = new Hikosachi_Client(get_option('hikosachi_token', ''));
    $client->send_report($client->get_client_ip(), 'wp_login_failed');
});

// === 2b. Application Password 認証失敗検知 ===
// REST API リクエストは認証済みならIPブロックを迂回できるため（check_and_block()参照）、
// Application Password の総当たり試行も wp_login_failed と同じ通報種別で検知する
// （report.php 側の type ホワイトリストに未登録の種別を追加しなくて済むよう既存の
// 'wp_login_failed' を流用している）。
add_action('application_password_failed_authentication', function() {
    $client = new Hikosachi_Client(get_option('hikosachi_token', ''));
    $client->send_report($client->get_client_ip(), 'wp_login_failed');
});

// === 2c. 管理画面・ログインは日本国内からのみ（v3.5.0〜・Professional 以上・設定で有効にした場合のみ） ===
// wp-admin は上の init で、ログイン画面は login_init で判定する（ログイン URL を変えるプラグインでも login_init は発火する）。
// 海外で締め出されたときは wp-config.php に define('HIKOSACHI_DISABLE_COUNTRY_LIMIT', true); を書けば止まる。
function hikosachi_country_limit_enabled() {
    if (defined('HIKOSACHI_DISABLE_COUNTRY_LIMIT') && HIKOSACHI_DISABLE_COUNTRY_LIMIT) return false;
    $options = get_option('hikosachi_options', []);
    return get_option('hikosachi_token', '') !== '' && !empty($options['jp_only']);
}

function hikosachi_country_allow_text() {
    $options = get_option('hikosachi_options', []);
    return isset($options['jp_allow_ips']) ? (string)$options['jp_allow_ips'] : '';
}

add_action('login_init', function() {
    if (!hikosachi_country_limit_enabled()) return;
    $client = new Hikosachi_Client(get_option('hikosachi_token', ''));
    $client->check_country_access(hikosachi_country_allow_text());
}, 1);

// === 3. 定期実行 (Cron) 設定 ===
register_activation_hook(__FILE__, function() {
    if (!wp_next_scheduled(Hikosachi_Client::CRON_HOOK)) {
        wp_schedule_event(time(), 'hourly', Hikosachi_Client::CRON_HOOK);
    }
});

register_deactivation_hook(__FILE__, function() {
    wp_clear_scheduled_hook(Hikosachi_Client::CRON_HOOK);
    wp_clear_scheduled_hook(Hikosachi_Client::INVENTORY_HOOK);
    wp_clear_scheduled_hook(HIKOSACHI_INTEGRITY_HOOK);
});

add_action('admin_init', function() {
    if (!wp_next_scheduled(Hikosachi_Client::CRON_HOOK)) {
        wp_schedule_event(time(), 'hourly', Hikosachi_Client::CRON_HOOK);
    }
});

add_action(Hikosachi_Client::CRON_HOOK, 'hikosachi_run_scheduled_update');

function hikosachi_run_scheduled_update() {
    if (!hikosachi_service_enabled()) return;
    $client = new Hikosachi_Client(get_option('hikosachi_token', ''));
    $client->fetch_blocklist();
    // 貯めた通報をまとめて送る（v3.8.0〜。API キーがあるサイトのみ。予備の更新からもここを通る）
    $client->flush_reports();

    // 日本の IP 範囲はほとんど変わらないので 1 日 1 回（毎時の cron のうち、前回から 1 日経ったときだけ）
    if (hikosachi_country_limit_enabled()) {
        $ranges = get_option(Hikosachi_Client::COUNTRY_RANGES_KEY, []);
        if (empty($ranges['fetched_at']) || time() - (int)$ranges['fetched_at'] >= DAY_IN_SECONDS) {
            $client->fetch_country_ranges();
        }
    }
}

// 利用をやめた（API キーを消し、無料の公開リストもやめた）ら、古いリストで遮断し続けないよう消す
function hikosachi_clear_cache_if_disabled() {
    if (!hikosachi_service_enabled()) {
        delete_option(Hikosachi_Client::CACHE_KEY);
    }
}
add_action('update_option_hikosachi_token', 'hikosachi_clear_cache_if_disabled');
add_action('update_option_hikosachi_options', 'hikosachi_clear_cache_if_disabled');
// API キーや無料の公開リストの選択を変えたら、前回の取得結果（キー無効・プラン等）を消す。
// 設定画面は結果が無いと 1 回取りに行くので、保存の直後に新しい状態が分かる。
add_action('update_option_hikosachi_token', function($old, $new) {
    if ((string)$old !== (string)$new) delete_option(Hikosachi_Client::FETCH_STATUS_KEY);
}, 10, 2);
add_action('update_option_hikosachi_options', function($old, $new) {
    if (empty($old['free_mode']) !== empty($new['free_mode'])) delete_option(Hikosachi_Client::FETCH_STATUS_KEY);
}, 10, 2);
add_action('deleted_option', function($option) {
    if ($option === 'hikosachi_token' || $option === 'hikosachi_options') hikosachi_clear_cache_if_disabled();
});

// === 3.1 予備の更新（v3.5.1〜） ===
// WP-Cron は訪問時に wp-cron.php へ自分自身でアクセスして動くため、サイト全体の Basic 認証・DISABLE_WP_CRON・
// ホスティングの WAF 等で止まることがある（ブロックリストが古いまま、利用者も気付けない）。
// 最後に取りに行ってから 2 時間（脆弱性のお知らせは 25 時間）以上たっていたら、通常の訪問の終わりに 1 回だけ実行する。
// WP-Cron が動いているサイトでは毎時取りに行くので、ここは何もしない。
define('HIKOSACHI_FALLBACK_INTERVAL', 2 * HOUR_IN_SECONDS);
define('HIKOSACHI_INVENTORY_FALLBACK_INTERVAL', 25 * HOUR_IN_SECONDS);
define('HIKOSACHI_FALLBACK_LOCK', 'hikosachi_fallback_lock');

function hikosachi_blocklist_overdue($now) {
    if (!hikosachi_service_enabled()) return false;
    $status = get_option(Hikosachi_Client::FETCH_STATUS_KEY, []);
    // 失敗（上限・キー無効・通信失敗）では成功時刻が進まないので、試みた時刻も見て連続で取りに行かない
    $last = max((int)get_option(Hikosachi_Client::UPDATE_TIME_KEY, 0), isset($status['at']) ? (int)$status['at'] : 0);
    return $now - $last >= HIKOSACHI_FALLBACK_INTERVAL;
}

function hikosachi_inventory_overdue($now) {
    if (!hikosachi_vuln_alert_enabled()) return false;
    $last = max((int)get_option(Hikosachi_Client::INVENTORY_TIME_KEY, 0), (int)get_option(Hikosachi_Client::INVENTORY_ATTEMPT_KEY, 0));
    return $now - $last >= HIKOSACHI_INVENTORY_FALLBACK_INTERVAL;
}

// 同時に多数の訪問があっても 1 回だけ実行する。add_option は INSERT ... ON DUPLICATE KEY UPDATE なので同時に呼ぶと
// どちらも成功する。INSERT IGNORE と条件付き UPDATE の件数で、1 つだけが取れるようにする。
// ロックは終わっても外さず 10 分で切れる（終わった直後に外すと、その前に「古い」と判断していた訪問がもう一度取りに行く）。
function hikosachi_acquire_fallback_lock($now) {
    global $wpdb;
    // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- An atomic lock needs INSERT IGNORE / conditional UPDATE; the options API cannot do this and the value must not be cached.
    $inserted = $wpdb->query($wpdb->prepare(
        "INSERT IGNORE INTO {$wpdb->options} (option_name, option_value, autoload) VALUES (%s, %s, 'no')",
        HIKOSACHI_FALLBACK_LOCK, (string)$now));
    if ($inserted === 1) return true;
    $locked_at = (string)$wpdb->get_var($wpdb->prepare(
        "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", HIKOSACHI_FALLBACK_LOCK));
    if ($now - (int)$locked_at < 10 * MINUTE_IN_SECONDS) return false;
    // 期限切れ：読んだ値のままのときだけ書き換える（同時に来ても 1 つだけが成功する）
    $updated = $wpdb->query($wpdb->prepare(
        "UPDATE {$wpdb->options} SET option_value = %s WHERE option_name = %s AND option_value = %s",
        (string)$now, HIKOSACHI_FALLBACK_LOCK, $locked_at));
    // phpcs:enable
    return $updated === 1;
}

add_action('shutdown', 'hikosachi_fallback_update', 1000);

function hikosachi_fallback_update() {
    if ((defined('DOING_CRON') && DOING_CRON) || (defined('WP_CLI') && WP_CLI) || wp_installing()) return;
    $now = time();
    $blocklist = hikosachi_blocklist_overdue($now);
    $inventory = hikosachi_inventory_overdue($now);
    if (!$blocklist && !$inventory) return;
    if (!hikosachi_acquire_fallback_lock($now)) return;

    // 応答を先に返してから取りに行き、表示を遅くしない（使えない環境ではそのまま続ける）
    if (function_exists('fastcgi_finish_request')) {
        fastcgi_finish_request();
    } elseif (function_exists('litespeed_finish_request')) {
        litespeed_finish_request();
    }
    ignore_user_abort(true);

    if ($blocklist) hikosachi_run_scheduled_update();
    if ($inventory) {
        $client = new Hikosachi_Client(get_option('hikosachi_token', ''));
        $client->send_inventory();
    }
}

// === 3.5 脆弱性のお知らせ（v3.4.0〜・設定で有効にした場合のみ） ===
// インストール済みのプラグイン/テーマの一覧を 1 日 1 回と、追加・更新・削除の直後に Hikosachi へ送る。
// Hikosachi 側で脆弱性データベースと照合し、影響があればメールとマイページで知らせる。
function hikosachi_vuln_alert_enabled() {
    $options = get_option('hikosachi_options', []);
    return get_option('hikosachi_token', '') !== '' && !empty($options['vuln_alert']);
}

add_action('admin_init', function() {
    $scheduled = wp_next_scheduled(Hikosachi_Client::INVENTORY_HOOK);
    if (hikosachi_vuln_alert_enabled() && !$scheduled) {
        wp_schedule_event(time() + 300, 'daily', Hikosachi_Client::INVENTORY_HOOK);
    } elseif (!hikosachi_vuln_alert_enabled() && $scheduled) {
        wp_clear_scheduled_hook(Hikosachi_Client::INVENTORY_HOOK);
    }
});

add_action(Hikosachi_Client::INVENTORY_HOOK, function() {
    if (!hikosachi_vuln_alert_enabled()) return;
    $client = new Hikosachi_Client(get_option('hikosachi_token', ''));
    $client->send_inventory();
});

// 変更の直後は 1 分後に 1 回だけ送る（まとめて更新したときに何度も送らない）
function hikosachi_schedule_inventory_soon() {
    if (!hikosachi_vuln_alert_enabled()) return;
    if (!wp_next_scheduled(Hikosachi_Client::INVENTORY_HOOK, ['changed'])) {
        wp_schedule_single_event(time() + 60, Hikosachi_Client::INVENTORY_HOOK, ['changed']);
    }
}
add_action('upgrader_process_complete', 'hikosachi_schedule_inventory_soon');
add_action('activated_plugin', 'hikosachi_schedule_inventory_soon');
add_action('deactivated_plugin', 'hikosachi_schedule_inventory_soon');
add_action('deleted_plugin', 'hikosachi_schedule_inventory_soon');
add_action('switch_theme', 'hikosachi_schedule_inventory_soon');
// 設定で有効にした直後も送る
add_action('update_option_hikosachi_options', 'hikosachi_schedule_inventory_soon');
add_action('add_option_hikosachi_options', 'hikosachi_schedule_inventory_soon');
