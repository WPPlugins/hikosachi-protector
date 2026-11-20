<?php
/**
 * プラグインを「削除」したときに、保存した設定・ブロックリスト・予定を消す（v3.6.0〜）。
 * 無効化だけでは呼ばれない（設定は残る）。
 */

if (!defined('WP_UNINSTALL_PLUGIN')) exit;

$hikosachi_options = [
    'hikosachi_token',
    'hikosachi_options',
    'hikosachi_blocklist_cache',
    'hikosachi_last_update',
    'hikosachi_fetch_status',
    'hikosachi_inventory_last',
    'hikosachi_inventory_attempt',
    'hikosachi_country_ranges',
    'hikosachi_fallback_lock',
    'hikosachi_vuln_notice_dismissed',
    'hikosachi_setup_notice_dismissed',
    'hikosachi_plans_notice_dismissed',
    'hikosachi_integrity_result',
    'hikosachi_integrity_admins',
    'hikosachi_integrity_notice_dismissed',
    'hikosachi_settings_version',
    'hikosachi_report_queue',
    'hikosachi_report_sending',
];
foreach ($hikosachi_options as $hikosachi_option) {
    delete_option($hikosachi_option);
}
delete_transient('hikosachi_cron_probe');
wp_clear_scheduled_hook('hikosachi_daily_update');
wp_clear_scheduled_hook('hikosachi_inventory_sync');
wp_clear_scheduled_hook('hikosachi_inventory_sync', ['changed']);
wp_clear_scheduled_hook('hikosachi_integrity_check');
