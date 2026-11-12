<?php
/**
 * サイトシール（「Hikosachi 防御中」バッジ）。v3.6.0〜 は設定で「表示する」を選んだサイトだけに出す
 * （WordPress.org の規約 10：表のサイトへのクレジット・リンクは初期状態で表示しない）。
 */

if (!defined('ABSPATH')) exit;

function hikosachi_badge_enabled() {
    $options = get_option('hikosachi_options', []);
    return is_array($options) && !empty($options['show_badge']);
}

add_action('wp_enqueue_scripts', function() {
    if (!hikosachi_badge_enabled()) return;
    wp_enqueue_style('hikosachi-seal', plugins_url('assets/css/seal.css', HIKOSACHI_PROTECTOR_FILE), [], HIKOSACHI_PROTECTOR_VERSION);
});

add_action('wp_footer', function() {
    if (!hikosachi_badge_enabled()) return;
    $options = get_option('hikosachi_options', []);
    $class = (isset($options['badge_position']) && $options['badge_position'] === 'left') ? 'hikosachi-seal hikosachi-seal--left' : 'hikosachi-seal';
    ?>
    <div class="<?php echo esc_attr($class); ?>">
        <a href="https://hikosachi.com/" target="_blank" rel="noopener noreferrer" title="<?php esc_attr_e('Protected by Hikosachi Threat Intelligence', 'hikosachi-protector'); ?>">
            <span class="icon"><img src="<?php echo esc_url(plugins_url('assets/img/logomark.svg', HIKOSACHI_PROTECTOR_FILE)); ?>" alt="" width="16" height="16"></span><?php esc_html_e('Protected by Hikosachi', 'hikosachi-protector'); ?>
        </a>
    </div>
    <?php
});
