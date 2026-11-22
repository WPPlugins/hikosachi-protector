<?php
/**
 * ファイルと管理者の確認（v3.7.0〜・設定で有効にした場合のみ。Issue #48）
 *
 * 侵入された「後」に早く気付くための確認を 1 日 1 回行い、結果を設定画面とお知らせに出す。遮断・削除はしない。
 * - WordPress 本体のファイルを WordPress.org の公式チェックサムと照合（改変・欠落・本体のフォルダに紛れた見慣れない PHP）
 * - uploads フォルダの中の PHP などの実行ファイルと、PHP として実行させる設定を含む .htaccess / .user.ini
 * - 管理者アカウントの増減（初回と、利用者が「確認済み」にした時点との比較）
 * 結果はこのサイトの中だけに保存する。v3.9.0〜、利用者が「確認結果の件数を Hikosachi に送る」を有効にしたときだけ、
 * 件数（ファイル名・管理者の ID や名前は含めない）を「脆弱性のお知らせ」の一覧と一緒に送り、月次報告書に載せる（初期値は送らない）。
 * WordPress.org に無い有料プラグインや、配布物そのものの差し替えは照合できない（readme に明記）。
 * 共有サーバーでも止まらないよう、見つけたものだけを保持し、件数と時間に上限を設ける。上限や読めないフォルダで
 * 全部を確認できなかったときは「問題なし」と表示しない。
 */

if (!defined('ABSPATH')) exit;

define('HIKOSACHI_INTEGRITY_HOOK', 'hikosachi_integrity_check');
define('HIKOSACHI_INTEGRITY_RESULT', 'hikosachi_integrity_result');
define('HIKOSACHI_INTEGRITY_ADMINS', 'hikosachi_integrity_admins');
define('HIKOSACHI_INTEGRITY_DISMISSED', 'hikosachi_integrity_notice_dismissed');
define('HIKOSACHI_INTEGRITY_MAX_LIST', 50);
define('HIKOSACHI_INTEGRITY_MAX_SCAN', 300000);
define('HIKOSACHI_INTEGRITY_MAX_SECONDS', 20);
define('HIKOSACHI_INTEGRITY_EXECUTABLE', '/\.(php[0-9]?|phtml|phar|pht|phps|inc|shtml)$/i');
// .htaccess / .user.ini で、画像などを PHP として実行させたり、別のファイルを読み込ませたりする設定
define('HIKOSACHI_INTEGRITY_RISKY_CONFIG', '/\b(AddType|AddHandler|SetHandler|ForceType|php_value|php_flag|php_admin_value|auto_prepend_file|auto_append_file)\b/i');

function hikosachi_integrity_enabled() {
    $options = get_option('hikosachi_options', []);
    return is_array($options) && !empty($options['integrity']);
}

add_action('admin_init', function() {
    $scheduled = wp_next_scheduled(HIKOSACHI_INTEGRITY_HOOK);
    if (hikosachi_integrity_enabled() && !$scheduled) {
        wp_schedule_event(time() + 10 * MINUTE_IN_SECONDS, 'daily', HIKOSACHI_INTEGRITY_HOOK);
    } elseif (!hikosachi_integrity_enabled() && $scheduled) {
        wp_clear_scheduled_hook(HIKOSACHI_INTEGRITY_HOOK);
    }
});

add_action(HIKOSACHI_INTEGRITY_HOOK, function() {
    if (!hikosachi_integrity_enabled()) return;
    hikosachi_run_integrity_check();
    // 送る設定なら、確認した直後の件数を 1 分後の一覧の送信に載せる
    if (hikosachi_integrity_share_enabled() && function_exists('hikosachi_schedule_inventory_soon')) hikosachi_schedule_inventory_soon();
});

/** 件数を Hikosachi に送るか（v3.9.0〜。確認・脆弱性のお知らせ・送る、の 3 つが有効なときだけ。初期値は送らない） */
function hikosachi_integrity_share_enabled() {
    $options = get_option('hikosachi_options', []);
    return hikosachi_integrity_enabled() && !empty($options['integrity_share'])
        && function_exists('hikosachi_vuln_alert_enabled') && hikosachi_vuln_alert_enabled();
}

/**
 * 送る件数だけを取り出す。ファイル名・管理者の ID や名前は含めない。確認結果が無ければ null。
 * 項目は hikosachi.com の lib/SiteIntegrity.php の FIELDS と揃える。
 */
function hikosachi_integrity_counts($result) {
    if (!is_array($result) || empty($result['at'])) return null;
    $count = function($list) { return is_array($list) && isset($list['count']) ? (int)$list['count'] : 0; };
    $core = isset($result['core']) && is_array($result['core']) ? $result['core'] : [];
    $admins = isset($result['admins']) && is_array($result['admins']) ? $result['admins'] : [];
    return [
        'at' => (int)$result['at'],
        'core_modified' => $count(isset($core['modified']) ? $core['modified'] : null),
        'core_missing' => $count(isset($core['missing']) ? $core['missing'] : null),
        'core_unknown' => $count(isset($core['unknown']) ? $core['unknown'] : null),
        'uploads_executable' => $count(isset($result['uploads']) ? $result['uploads'] : null),
        'admins_total' => isset($admins['count']) ? (int)$admins['count'] : 0,
        'admins_added' => isset($admins['added']) && is_array($admins['added']) ? count($admins['added']) : 0,
        'admins_removed' => isset($admins['removed']) ? (int)$admins['removed'] : 0,
        'incomplete' => hikosachi_integrity_incomplete($result),
    ];
}

/** 確認を実行して結果を保存し、返す */
function hikosachi_run_integrity_check() {
    $deadline = microtime(true) + HIKOSACHI_INTEGRITY_MAX_SECONDS;
    $result = [
        'at'      => time(),
        'core'    => hikosachi_integrity_core($deadline),
        'uploads' => hikosachi_integrity_uploads($deadline),
        'admins'  => hikosachi_integrity_admins(),
    ];
    update_option(HIKOSACHI_INTEGRITY_RESULT, $result, false);
    return $result;
}

/** 長い一覧は先頭だけ残し、件数は別に持つ */
function hikosachi_integrity_list($items) {
    sort($items);
    return ['count' => count($items), 'items' => array_slice($items, 0, HIKOSACHI_INTEGRITY_MAX_LIST)];
}

/** 走査の状態（件数・読めなかったフォルダ・打ち切り） */
function hikosachi_integrity_state($deadline) {
    return ['scanned' => 0, 'unreadable' => 0, 'truncated' => false, 'deadline' => $deadline];
}

/**
 * $dir の中のファイルを 1 つずつ $callback(相対パス, 絶対パス) に渡す。一覧は持たない（メモリを使わない）。
 * 読めないフォルダは飛ばして数え、件数・時間の上限に達したら打ち切る。シンボリックリンクのフォルダには降りない。
 */
function hikosachi_integrity_walk($dir, $recursive, $callback, &$state) {
    if ($state['truncated'] || !is_dir($dir)) return;
    $dir = rtrim(wp_normalize_path($dir), '/');
    if (!is_readable($dir)) {
        $state['unreadable']++;
        return;
    }
    try {
        if ($recursive) {
            $directory = new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS);
            $filter = new RecursiveCallbackFilterIterator($directory, function($current) use (&$state) {
                if ($current->isDir() && !$current->isLink() && !$current->isReadable()) {
                    $state['unreadable']++;
                    return false;
                }
                return true;
            });
            $iterator = new RecursiveIteratorIterator($filter, RecursiveIteratorIterator::LEAVES_ONLY, RecursiveIteratorIterator::CATCH_GET_CHILD);
        } else {
            $iterator = new FilesystemIterator($dir, FilesystemIterator::SKIP_DOTS);
        }
        foreach ($iterator as $file) {
            if (++$state['scanned'] > HIKOSACHI_INTEGRITY_MAX_SCAN || microtime(true) > $state['deadline']) {
                $state['truncated'] = true;
                return;
            }
            if (!$file->isFile()) continue;
            // wp_normalize_path() は結果を関数内に溜め続ける（6 万ファイルで約 12MB）ので、ファイルごとには使わない
            $path = str_replace('\\', '/', $file->getPathname());
            $callback(substr($path, strlen($dir) + 1), $path);
        }
    } catch (Exception $e) {
        $state['unreadable']++;
    }
}

/** WordPress 本体のファイルを公式のチェックサムと照合する */
function hikosachi_integrity_core($deadline) {
    global $wp_version, $wp_local_package;
    require_once ABSPATH . 'wp-admin/includes/update.php';

    $locale = !empty($wp_local_package) ? $wp_local_package : 'en_US';
    $checksums = get_core_checksums($wp_version, $locale);
    $fallback = false;
    if (!is_array($checksums) && $locale !== 'en_US') {
        // 翻訳版のチェックサムが無いときは英語版で代用する。翻訳版では内容の違うファイルがあるので「変更」は出さない
        $checksums = get_core_checksums($wp_version, 'en_US');
        $fallback = true;
    }
    if (!is_array($checksums) || !$checksums) {
        return ['error' => 'checksums_unavailable'];
    }

    $root = wp_normalize_path(ABSPATH);
    $modified = [];
    $missing = [];
    $unreadable_files = [];
    foreach ($checksums as $file => $md5) {
        if (strpos($file, 'wp-content/') === 0) continue; // テーマ・プラグイン・翻訳は利用者が変える場所
        $path = $root . $file;
        if (!file_exists($path)) {
            // readme.html などを消すのは一般的な対策なので、欠けた PHP だけを数える
            if (preg_match(HIKOSACHI_INTEGRITY_EXECUTABLE, $file)) $missing[] = $file;
            continue;
        }
        $actual = is_readable($path) ? md5_file($path) : false;
        if ($actual === false) {
            $unreadable_files[] = $file;
        } elseif (!$fallback && $actual !== $md5) {
            $modified[] = $file;
        }
    }

    // 本体のフォルダに紛れた見慣れない PHP（偽の本体ファイルの手口）。最上位は wp-config.php を除く
    $unknown = [];
    $state = hikosachi_integrity_state($deadline);
    foreach ([['', false], ['wp-admin', true], ['wp-includes', true]] as $place) {
        list($sub, $recursive) = $place;
        hikosachi_integrity_walk($root . $sub, $recursive, function($relative) use ($sub, $checksums, &$unknown) {
            $file = $sub === '' ? $relative : $sub . '/' . $relative;
            if ($file === 'wp-config.php' || isset($checksums[$file])) return;
            if (preg_match(HIKOSACHI_INTEGRITY_EXECUTABLE, $file)) $unknown[] = $file;
        }, $state);
    }

    return [
        'version'    => $wp_version,
        'fallback'   => $fallback,
        'modified'   => hikosachi_integrity_list($modified),
        'missing'    => hikosachi_integrity_list($missing),
        'unknown'    => hikosachi_integrity_list($unknown),
        'unreadable_files' => hikosachi_integrity_list($unreadable_files),
        'unreadable' => $state['unreadable'],
        'truncated'  => $state['truncated'],
    ];
}

/** 小さなファイルの中身（読めなければ null） */
function hikosachi_integrity_read_small($path, $max_bytes) {
    if (!is_readable($path)) return null;
    $size = filesize($path);
    if ($size === false || $size > $max_bytes) return null;
    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Reads a small local file for inspection only; nothing is written.
    $content = file_get_contents($path);
    return $content === false ? null : $content;
}

/**
 * 中身が PHP のコメントだけの index.php（「Silence is golden」。多くのプラグインがフォルダの一覧表示を防ぐために置く）か。
 * 正規表現ではなく PHP のトークンで調べ、コメント・空白・開始/終了タグ以外が 1 つでもあれば除外しない。
 */
function hikosachi_integrity_is_placeholder($path) {
    if (basename($path) !== 'index.php') return false;
    $content = hikosachi_integrity_read_small($path, 200);
    if ($content === null || !function_exists('token_get_all')) return false;
    $tokens = token_get_all($content);
    if (!$tokens || !is_array($tokens[0]) || $tokens[0][0] !== T_OPEN_TAG) return false;
    foreach ($tokens as $token) {
        if (!is_array($token)) return false;
        if (in_array($token[0], [T_OPEN_TAG, T_COMMENT, T_DOC_COMMENT, T_WHITESPACE, T_CLOSE_TAG], true)) continue;
        if ($token[0] === T_INLINE_HTML && trim($token[1]) === '') continue;
        return false;
    }
    return true;
}

/** uploads フォルダの中の実行ファイルと、PHP として実行させる設定を含む .htaccess / .user.ini */
function hikosachi_integrity_uploads($deadline) {
    $uploads = wp_upload_dir(null, false);
    if (empty($uploads['basedir'])) return ['error' => 'uploads_unavailable'];
    $found = [];
    $state = hikosachi_integrity_state($deadline);
    hikosachi_integrity_walk($uploads['basedir'], true, function($relative, $path) use (&$found) {
        $name = strtolower(basename($relative));
        if ($name === '.htaccess' || $name === '.user.ini') {
            $content = hikosachi_integrity_read_small($path, 65536);
            if ($content === null || preg_match(HIKOSACHI_INTEGRITY_RISKY_CONFIG, $content)) $found[] = $relative;
            return;
        }
        if (!preg_match(HIKOSACHI_INTEGRITY_EXECUTABLE, $relative)) return;
        if (hikosachi_integrity_is_placeholder($path)) return;
        $found[] = $relative;
    }, $state);
    $list = hikosachi_integrity_list($found);
    $list['unreadable'] = $state['unreadable'];
    $list['truncated'] = $state['truncated'];
    return $list;
}

/** 管理者の ID（昇順） */
function hikosachi_integrity_admin_ids() {
    $ids = array_map('intval', get_users(['role' => 'administrator', 'fields' => 'ID']));
    sort($ids);
    return $ids;
}

/** 管理者の増減。基準は初回の確認時と、利用者が「確認済みにする」を押した時点 */
function hikosachi_integrity_admins() {
    $current = hikosachi_integrity_admin_ids();
    $baseline = get_option(HIKOSACHI_INTEGRITY_ADMINS);
    $first = !is_array($baseline);
    if ($first) {
        update_option(HIKOSACHI_INTEGRITY_ADMINS, $current, false);
        $baseline = $current;
    }
    $baseline = array_map('intval', $baseline);
    return [
        'count'    => count($current),
        'added'    => array_values(array_diff($current, $baseline)),
        'removed'  => count(array_diff($baseline, $current)),
        'baseline_new' => $first,
    ];
}

/** 結果に「見てほしいもの」があるか（お知らせを出すかの判断） */
function hikosachi_integrity_findings($result) {
    if (!is_array($result)) return 0;
    $n = 0;
    foreach (['modified', 'missing', 'unknown'] as $key) {
        $n += isset($result['core'][$key]['count']) ? (int)$result['core'][$key]['count'] : 0;
    }
    $n += isset($result['uploads']['count']) ? (int)$result['uploads']['count'] : 0;
    $n += isset($result['admins']['added']) ? count($result['admins']['added']) : 0;
    $n += isset($result['admins']['removed']) ? (int)$result['admins']['removed'] : 0;
    return $n;
}

/** 全部を確認できなかったか（取得できない・打ち切り・読めないフォルダやファイル・英語版で代用） */
function hikosachi_integrity_incomplete($result) {
    if (!is_array($result)) return true;
    $core = isset($result['core']) ? $result['core'] : [];
    $uploads = isset($result['uploads']) ? $result['uploads'] : [];
    return !empty($core['error']) || !empty($core['fallback']) || !empty($core['truncated']) || !empty($core['unreadable'])
        || !empty($core['unreadable_files']['count'])
        || !empty($uploads['error']) || !empty($uploads['truncated']) || !empty($uploads['unreadable']);
}

/** お知らせを閉じたかを判断するための、結果の中身の要約（同じ内容なら再表示しない） */
function hikosachi_integrity_signature($result) {
    if (!is_array($result)) return '';
    unset($result['at']);
    return md5((string)wp_json_encode($result));
}

// 「今すぐ確認」と「管理者を確認済みにする」（設定画面のボタン）
add_action('admin_init', function() {
    if (!current_user_can('manage_options')) return;
    // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Only checks which button was pressed; the nonce is verified right below before anything is done.
    $run = isset($_POST['hikosachi_integrity_run']);
    // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Same as above.
    $ack = isset($_POST['hikosachi_integrity_ack']);
    if (!$run && !$ack) return;
    check_admin_referer('hikosachi_integrity_action');
    if ($ack) update_option(HIKOSACHI_INTEGRITY_ADMINS, hikosachi_integrity_admin_ids(), false);
    if (hikosachi_integrity_enabled()) hikosachi_run_integrity_check();
    wp_safe_redirect(admin_url('options-general.php?page=hikosachi-settings#hikosachi-integrity'));
    exit;
});

// 見つかったものがあれば、ダッシュボードとプラグイン一覧で知らせる（閉じられる。内容が変わったら再表示）
add_action('admin_notices', function() {
    if (!hikosachi_integrity_enabled() || !current_user_can('manage_options')) return;
    $screen = function_exists('get_current_screen') ? get_current_screen() : null;
    if (!$screen || !in_array($screen->id, ['dashboard', 'plugins'], true)) return;
    $result = get_option(HIKOSACHI_INTEGRITY_RESULT);
    if (!hikosachi_integrity_findings($result)) return;
    if (get_option(HIKOSACHI_INTEGRITY_DISMISSED) === hikosachi_integrity_signature($result)) return;
    $dismiss = wp_nonce_url(add_query_arg('hikosachi_dismiss', 'integrity'), 'hikosachi_dismiss_notice');
    printf(
        '<div class="notice notice-warning"><p><strong>%1$s</strong> %2$s <a href="%3$s">%4$s</a> &nbsp; <a href="%5$s">%6$s</a></p></div>',
        esc_html__('Hikosachi: the file and administrator check found items to review.', 'hikosachi-protector'),
        esc_html__('They are not always signs of an attack, but please check them.', 'hikosachi-protector'),
        esc_url(admin_url('options-general.php?page=hikosachi-settings#hikosachi-integrity')),
        esc_html__('See the results', 'hikosachi-protector'),
        esc_url($dismiss),
        esc_html__('Dismiss', 'hikosachi-protector')
    );
});

/** 一覧を表示する（件数が多いときは先頭だけと残りの件数） */
function hikosachi_integrity_print_list($title, $list) {
    if (empty($list['count'])) return;
    echo '<p><strong>' . esc_html($title) . '</strong> (' . esc_html(number_format_i18n((int)$list['count'])) . ')</p><ul style="list-style:disc; padding-left:20px; margin-top:0;">';
    foreach ($list['items'] as $item) {
        echo '<li><code>' . esc_html($item) . '</code></li>';
    }
    if ($list['count'] > count($list['items'])) {
        /* translators: %s: number of items not shown */
        echo '<li>' . esc_html(sprintf(__('and %s more', 'hikosachi-protector'), number_format_i18n((int)$list['count'] - count($list['items'])))) . '</li>';
    }
    echo '</ul>';
}

/** 管理者のログイン名の一覧 */
function hikosachi_integrity_admin_names($ids) {
    $names = [];
    foreach ($ids as $id) {
        $user = get_userdata((int)$id);
        $names[] = $user ? $user->user_login : '#' . (int)$id;
    }
    return ['count' => count($names), 'items' => array_slice($names, 0, HIKOSACHI_INTEGRITY_MAX_LIST)];
}

/** 設定画面の結果のカード */
function hikosachi_render_integrity_card() {
    if (!hikosachi_integrity_enabled()) return;
    $result = get_option(HIKOSACHI_INTEGRITY_RESULT);
    ?>
    <div class="card" id="hikosachi-integrity" style="max-width: 640px; padding: 12px 20px; margin-top: 20px;">
        <h2><?php esc_html_e('File and administrator check', 'hikosachi-protector'); ?></h2>
        <?php if (!is_array($result)): ?>
            <p><?php esc_html_e('The first check has not run yet.', 'hikosachi-protector'); ?></p>
        <?php else: ?>
            <p style="color:#666; font-size:0.9em;"><?php esc_html_e('Last check:', 'hikosachi-protector'); ?> <?php echo esc_html(hikosachi_format_time((int)$result['at'])); ?></p>
            <?php
            $core = $result['core'];
            if (!empty($core['error'])) {
                echo '<p>' . esc_html__('The official checksums of WordPress could not be downloaded, so the WordPress files were not checked this time.', 'hikosachi-protector') . '</p>';
            } else {
                if (!empty($core['fallback'])) {
                    echo '<p>' . esc_html__('The checksums for your language version of WordPress were not available, so changed files were not checked. Missing and unknown files were checked.', 'hikosachi-protector') . '</p>';
                }
                hikosachi_integrity_print_list(__('Modified WordPress files', 'hikosachi-protector'), $core['modified']);
                hikosachi_integrity_print_list(__('Missing WordPress files', 'hikosachi-protector'), $core['missing']);
                hikosachi_integrity_print_list(__('Unknown PHP files in the WordPress folders', 'hikosachi-protector'), $core['unknown']);
                hikosachi_integrity_print_list(__('WordPress files that could not be read', 'hikosachi-protector'), $core['unreadable_files']);
            }
            $uploads = $result['uploads'];
            if (!empty($uploads['error'])) {
                echo '<p>' . esc_html__('The uploads folder could not be found, so it was not checked.', 'hikosachi-protector') . '</p>';
            } else {
                hikosachi_integrity_print_list(__('Executable files and PHP settings in the uploads folder', 'hikosachi-protector'), $uploads);
            }
            $admins = $result['admins'];
            if (!empty($admins['baseline_new'])) {
                echo '<p>' . esc_html__('The current administrators were saved as the starting point. Please make sure you recognise all of them:', 'hikosachi-protector') . '</p>';
                hikosachi_integrity_print_list(__('Current administrators', 'hikosachi-protector'), hikosachi_integrity_admin_names(hikosachi_integrity_admin_ids()));
            }
            if (!empty($admins['added'])) {
                hikosachi_integrity_print_list(__('Administrators added since you last reviewed', 'hikosachi-protector'), hikosachi_integrity_admin_names($admins['added']));
            }
            if (!empty($admins['removed'])) {
                /* translators: %s: number of administrators */
                echo '<p><strong>' . esc_html(sprintf(__('Administrators removed since you last reviewed: %s', 'hikosachi-protector'), number_format_i18n((int)$admins['removed']))) . '</strong></p>';
            }
            if (hikosachi_integrity_incomplete($result)) {
                echo '<p style="color:#996800;">' . esc_html__('Not everything could be checked this time (some folders or files could not be read, the check reached its time or file limit, or the official checksums were not available).', 'hikosachi-protector') . '</p>';
            } elseif (!hikosachi_integrity_findings($result)) {
                echo '<p style="color:#2e7d32;">' . esc_html__('Nothing to review was found.', 'hikosachi-protector') . '</p>';
            }
            ?>
        <?php endif; ?>
        <form method="post" style="display:inline;">
            <?php wp_nonce_field('hikosachi_integrity_action'); ?>
            <button type="submit" name="hikosachi_integrity_run" value="1" class="button button-secondary"><?php esc_html_e('Run the check now', 'hikosachi-protector'); ?></button>
            <?php if (is_array($result) && (!empty($result['admins']['added']) || !empty($result['admins']['removed']))): ?>
                <button type="submit" name="hikosachi_integrity_ack" value="1" class="button"><?php esc_html_e('Mark the administrators as reviewed', 'hikosachi-protector'); ?></button>
            <?php endif; ?>
        </form>
        <p class="description" style="margin-top:8px;"><?php esc_html_e('Some hosts and plugins change WordPress files or place PHP files in uploads for legitimate reasons. Nothing is deleted or blocked by this check. If you find something you do not recognise, ask your host or a security professional.', 'hikosachi-protector'); ?></p>
    </div>
    <?php
}
