<?php
/**
 * hikosachi-client.php - Hikosachi Client Library
 * v3.8.0 (WordPress Native)
 *
 * v3.8.0: 通報を 1 件ずつ送るのをやめ、「IP×種類」の回数をサイトに貯めて 1 時間に 1 回まとめて送る（flush_reports()）。
 *         hikosachi.com への通信が、通信失敗か API の JSON でない 403（ホスティング側の遮断）になったら、
 *         IPv4 に限定して 1 回だけやり直す（remote()）。それでも遮断されたら「キー無効」ではなく「遮断」と表示する。
 *         2026-11 に、同じ IPv6 /64 の 2 サイトからの通信がホスティング側で遮断され、リストの取得が止まったため。
 *
 * v3.6.1: WordPress.org の言語パックができるまで、同梱の日本語訳を読み込む（最初の公開版）。
 * v3.6.0: WordPress.org の審査基準に合わせた。文言を翻訳できる形に（英語が元・日本語は翻訳）、遮断画面は wp_die()、
 *         $_SERVER は hikosachi_server_value() で読む、error_log() は使わない（結果は FETCH_STATUS_KEY 等に残る）。
 *
 * v3.5.1: fetch_blocklist() の結果（成功・キー無効・サイト数の上限・429・通信失敗）とプランを FETCH_STATUS_KEY に残す。
 *         上限に達したときもキー無効と同じログになっていたのを区別。send_inventory() は送信を試みた時刻も残す。
 *
 * v3.5.0: 「管理画面・ログインは日本国内からのみ」（Professional 以上・設定で有効にしたサイトのみ。既定は無効）。
 *         日本の IP 範囲（APNIC の割り当て記録）を fetch_country_ranges() で 1 日 1 回取得し、
 *         check_country_access() で wp-admin・wp-login.php への日本以外からのアクセスを 403 にする。
 *
 * v3.4.0: 「脆弱性のお知らせ」用に、インストール済みのプラグイン/テーマの一覧を送る send_inventory() を追加
 *         （設定で有効にしたサイトのみ。既定は無効）。
 *
 * v3.3.1: CF-Connecting-IP を接続元に関係なく信頼していたため、Cloudflare を通らずに直接
 *         接続した攻撃者がこのヘッダに別の IP を入れると、遮断をすり抜けられた。接続元
 *         （REMOTE_ADDR）が Cloudflare のエッジかプライベート/ループバックのときだけ使うよう修正。
 *
 * v3.1.0: get_client_ip() で X-Forwarded-For を無条件に信頼していた（攻撃者が
 *         任意 IP を通報・遮断させられる）のを修正。XFF は wp-config.php で
 *         define('HIKOSACHI_TRUST_XFF', true) を定義した場合のみ参照する。
 *         CF-Connecting-IP は従来どおり優先（Cloudflare 配下で実訪問者を通報するため）。
 */

if (!defined('ABSPATH')) exit;

/**
 * $_SERVER の値を文字列で返す（v3.6.0〜）。攻撃の検知・IP の判定・通報に使うだけで、画面への表示や保存はしない。
 * sanitize_text_field() は %2e%2e 等の符号化を消して検知できなくなるので使わず、制御文字だけを除く。
 * 長さは制限しない（制限すると、長い URL の後ろに置いた ../ や .php を検知できなくなるため）。
 */
function hikosachi_server_value($key) {
    if (!isset($_SERVER[$key]) || !is_scalar($_SERVER[$key])) return '';
    // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- The raw value is needed to detect attacks (sanitize_text_field() strips %2e%2e). Control characters are removed below; the value is never printed or stored.
    $value = (string) wp_unslash($_SERVER[$key]);
    return (string) preg_replace('/[\x00-\x1F\x7F]/', '', $value);
}

class Hikosachi_Client {
    // 本番サーバーのURL
    const API_URL = 'https://hikosachi.com/api/feed.php';
    const REPORT_URL = 'https://hikosachi.com/api/report.php';
    const INVENTORY_URL = 'https://hikosachi.com/api/inventory.php';

    const CACHE_KEY = 'hikosachi_blocklist_cache';
    const UPDATE_TIME_KEY = 'hikosachi_last_update';
    const CRON_HOOK = 'hikosachi_daily_update';
    const INVENTORY_HOOK = 'hikosachi_inventory_sync';
    const INVENTORY_TIME_KEY = 'hikosachi_inventory_last';
    const COUNTRY_RANGES_URL = 'https://hikosachi.com/api/country-ranges.php?cc=JP';
    const COUNTRY_RANGES_KEY = 'hikosachi_country_ranges';
    const FETCH_STATUS_KEY = 'hikosachi_fetch_status';
    const INVENTORY_ATTEMPT_KEY = 'hikosachi_inventory_attempt';
    const API_HOST = 'hikosachi.com';

    // 送る前の通報（v3.8.0〜）。「種類|IP」をキーに回数・最後の URL・UA・時刻を持つ
    const REPORT_QUEUE_KEY = 'hikosachi_report_queue';
    const REPORT_SENDING_KEY = 'hikosachi_report_sending'; // 送信中の分。送り終える前に処理が止まっても次回に送る
    const REPORT_QUEUE_MAX = 200;  // これ以上の IP×種類は数えない（攻撃のたびに読み書きするので小さく保つ）
    const REPORT_COUNT_MAX = 30;   // hikosachi.com は 1 サイトが同じ IP を 1 日に 30 回までしか保存しない

    private $token;

    public function __construct($token) {
        $this->token = trim($token);
    }

    /**
     * ブロックリストの更新
     * キーがなくても「無料版」として取得を試みる
     */
    public function fetch_blocklist() {
        $url = self::API_URL;
        
        // トークンがある場合のみクエリに追加（なければ無料版リストが返る）
        if (!empty($this->token)) {
            $url = add_query_arg('key', $this->token, $url);
        }
        
        $response = self::remote('GET', $url, [
            'timeout' => 15,
            'user-agent' => self::user_agent()
        ]);

        if (is_wp_error($response)) {
            $this->save_fetch_status('error');
            return false;
        }

        $code = wp_remote_retrieve_response_code($response);
        $body = wp_remote_retrieve_body($response);
        $data = json_decode($body, true);

        if ($code !== 200 || empty($body)) {
            // 403 はキーが無効なときと、契約のサイト数の上限に達したときの両方で返る（本文の error で見分ける）。
            // feed.php の 403 は必ず JSON。JSON でない 403 は hikosachi.com より手前（ホスティングの WAF 等）で止められている
            $error = is_array($data) && isset($data['error']) ? (string)$data['error'] : '';
            if ($code === 403 && !is_array($data)) {
                $this->save_fetch_status('blocked');
            } elseif ($code === 403 && stripos($error, 'site limit') !== false) {
                $this->save_fetch_status('site_limit');
            } elseif ($code === 403) {
                $this->save_fetch_status('invalid_key');
            } elseif ($code === 429) {
                $this->save_fetch_status('rate_limit');
            } else {
                $this->save_fetch_status('error');
            }
            return false;
        }

        if (is_array($data) && isset($data['ips']) && is_array($data['ips'])) {
            update_option(self::CACHE_KEY, $data['ips'], false);
            update_option(self::UPDATE_TIME_KEY, time(), false);
            $this->save_fetch_status('ok', isset($data['plan']) ? (string)$data['plan'] : null);
            return count($data['ips']);
        }

        $this->save_fetch_status('error');
        return false;
    }

    /**
     * 直近の取得結果を残す（v3.5.1〜）。管理画面の表示と、予備の更新の間隔の判断に使う。
     * status: ok / site_limit / invalid_key / rate_limit / blocked（v3.8.0〜）/ error。plan は成功したときだけ更新する。
     */
    private function save_fetch_status($status, $plan = null) {
        $saved = get_option(self::FETCH_STATUS_KEY, []);
        $saved = is_array($saved) ? $saved : [];
        $saved['status'] = $status;
        $saved['at'] = time();
        if ($plan !== null) {
            $saved['plan'] = $plan;
        } elseif ($status === 'invalid_key') {
            unset($saved['plan']);
        }
        update_option(self::FETCH_STATUS_KEY, $saved, false);
    }

    /**
     * IPチェックと遮断実行
     */
    public function check_and_block() {
        // admin-ajax.php / admin-post.php でも is_admin() は true になる。ここは未ログインで叩ける
        // 主要な攻撃経路なので、管理画面のページ表示だけを除外する（ブロック対象IPの素通りを防ぐ）。
        $is_ajax = defined('DOING_AJAX') && DOING_AJAX;
        $is_admin_post = basename(hikosachi_server_value('SCRIPT_NAME')) === 'admin-post.php';
        if ((is_admin() && !$is_ajax && !$is_admin_post) || (defined('WP_CLI') && WP_CLI) || (defined('DOING_CRON') && DOING_CRON)) {
            return;
        }

        $ip = $this->get_client_ip();

        if (empty($ip)) return;

        $blocked_ips = get_option(self::CACHE_KEY, []);
        if (empty($blocked_ips) || !in_array($ip, $blocked_ips, true)) return;

        // 購読者等の低権限アカウントでは対象外にしない（漏洩した低権限アカウントの
        // パスワードだけではブロックを回避できないようにする）。
        // admin-ajax.php / admin-post.php はログイン中の編集者を止めない（記事編集中の自動保存・heartbeat 等）。
        $is_rest_request = $this->is_rest_url();
        if (($is_rest_request || $is_ajax || $is_admin_post) && is_user_logged_in() && current_user_can('edit_posts')) {
            return;
        }

        // REST API は、アプリケーションパスワード（CI/CD 等のサーバー間連携）で認証した編集者を止めない。
        // init の時点では WordPress がまだアプリケーションパスワードを使わない（REST_REQUEST が parse_request で
        // 決まるまで「API の要求」と見なさない）ため、is_user_logged_in() では分からない。
        // v3.2.0〜3.9.1 はそのため認証済みでも止めていた（v3.9.2 で修正）。判定を後に延ばすと、その間に
        // 他のプラグインの処理（wp_loaded のログインフォーム等）が動いてしまうので、ここで本体と同じ方法で確かめる。
        if ($is_rest_request && $this->is_app_password_editor()) {
            return;
        }

        $this->block($ip);
    }

    /**
     * WordPress の REST API への要求か（init の時点で判定する）。
     * URL のどこかに /wp-json があるだけでは REST と見なさない。
     * 「/index.php/wp-json/」形式のパーマリンク（using_index_permalinks）にも対応する。
     */
    private function is_rest_url() {
        if (defined('REST_REQUEST') && REST_REQUEST) return true;
        if (basename(hikosachi_server_value('SCRIPT_NAME')) !== 'index.php') return false;
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Only checks whether the parameter exists to decide how to check the blocklist.
        if (isset($_GET['rest_route'])) return true;
        if (!function_exists('rest_get_url_prefix')) return false;
        $path = (string) wp_parse_url(hikosachi_server_value('REQUEST_URI'), PHP_URL_PATH);
        $home = rtrim((string) wp_parse_url(home_url('/'), PHP_URL_PATH), '/');
        $rest = trim(rest_get_url_prefix(), '/');
        foreach ([$home . '/' . $rest, $home . '/index.php/' . $rest] as $prefix) {
            if ($path === $prefix || strpos($path, $prefix . '/') === 0) return true;
        }
        return false;
    }

    /**
     * 送られたアプリケーションパスワードが正しく、その利用者が投稿を編集できるか（init の時点で確かめる）。
     * 本体の wp_authenticate_application_password() を、この 1 回だけ「API の要求」として呼ぶ
     * （REST の URL のときだけ呼ぶので、本体が後で行う判定と同じ結果になる）。
     */
    private function is_app_password_editor() {
        if (!function_exists('wp_authenticate_application_password')) return false;
        // Authorization ヘッダーは wp_fix_server_vars() が PHP_AUTH_USER / PHP_AUTH_PW に移している
        $user = hikosachi_server_value('PHP_AUTH_USER');
        $pass = hikosachi_server_value('PHP_AUTH_PW');
        if ($user === '' || $pass === '') return false;
        // 他のプラグインが同じ __return_true を足していても消さないよう、この場で作った関数を足して外す
        $is_api = function () { return true; };
        add_filter('application_password_is_api_request', $is_api, 999);
        $result = wp_authenticate_application_password(null, $user, $pass);
        remove_filter('application_password_is_api_request', $is_api, 999);
        return $result instanceof WP_User && user_can($result, 'edit_posts');
    }

    private function block($ip) {
        $this->report_blocked($ip);
        hikosachi_forbidden(__('Access denied. Your IP address has been blocked by Hikosachi Protector.', 'hikosachi-protector'));
    }

    private function report_blocked($ip) {
        // 無料ユーザーもブロックはするが、通報はしない（信頼性担保）
        if (!empty($this->token)) {
            $this->send_report($ip, 'blocked_hit');
        }
    }

    /**
     * 日本の IP 範囲を取得して保存する（v3.5.0〜。Professional 以上）。
     * @return string 'ok'（更新した）/ 'not_modified'（変更なし）/ 'forbidden'（キー無効・Free プラン）/ 'error'
     */
    public function fetch_country_ranges() {
        if (empty($this->token)) return 'forbidden';

        $saved = get_option(self::COUNTRY_RANGES_KEY, []);
        $headers = ['Authorization' => 'Bearer ' . $this->token];
        if (!empty($saved['etag']) && !empty($saved['v4'])) {
            $headers['If-None-Match'] = $saved['etag'];
        }
        $response = self::remote('GET', self::COUNTRY_RANGES_URL, [
            'timeout' => 15,
            'headers' => $headers,
            'user-agent' => self::user_agent(),
        ]);
        if (is_wp_error($response)) {
            return 'error';
        }

        $code = wp_remote_retrieve_response_code($response);
        if ($code === 304) {
            $saved['fetched_at'] = time();
            update_option(self::COUNTRY_RANGES_KEY, $saved, false);
            return 'not_modified';
        }
        if ($code === 403 && !self::is_api_json($response)) {
            // hikosachi.com より手前で止められた。契約の状態は分からないので、保存した範囲はそのまま使う（v3.8.0〜）
            return 'error';
        }
        if ($code === 403) {
            // 契約が終わった・Free プランになった。範囲を消すと check_country_access() は何も止めなくなる
            delete_option(self::COUNTRY_RANGES_KEY);
            return 'forbidden';
        }
        $data = json_decode(wp_remote_retrieve_body($response), true);
        // 壊れた・極端に少ないデータで締め出さないよう、形と件数を確かめてから置き換える
        if ($code !== 200 || !is_array($data) || !self::valid_ranges($data, 'v4', 8, 1000) || !self::valid_ranges($data, 'v6', 32, 0)) {
            return 'error';
        }
        update_option(self::COUNTRY_RANGES_KEY, [
            'v4' => $data['v4'],
            'v6' => $data['v6'],
            'serial' => isset($data['serial']) ? (string)$data['serial'] : '',
            'etag' => (string)wp_remote_retrieve_header($response, 'etag'),
            'fetched_at' => time(),
        ], false);
        return 'ok';
    }

    private static function valid_ranges($data, $key, $hexLen, $min) {
        if (!isset($data[$key]) || !is_array($data[$key]) || count($data[$key]) < $min) return false;
        foreach ($data[$key] as $r) {
            if (!is_array($r) || count($r) !== 2 || !is_string($r[0]) || !is_string($r[1])
                || strlen($r[0]) !== $hexLen || strlen($r[1]) !== $hexLen || !ctype_xdigit($r[0] . $r[1])) {
                return false;
            }
        }
        return true;
    }

    /**
     * $ip が日本の範囲に含まれるか。範囲を取得していないときは null（判定できない）。
     * 範囲は 16 進表記の [開始, 終了] を開始順に並べたもの（重なりなし）なので二分探索する。
     */
    public function is_japan_ip($ip) {
        $ranges = get_option(self::COUNTRY_RANGES_KEY, []);
        if (empty($ranges['v4'])) return null;
        $bin = @inet_pton($ip);
        if ($bin === false) return null;
        if (strlen($bin) === 16 && strncmp($bin, str_repeat("\x00", 10) . "\xff\xff", 12) === 0) {
            $bin = substr($bin, 12); // ::ffff:1.2.3.4 は IPv4 として見る
        }
        $list = strlen($bin) === 4 ? $ranges['v4'] : (isset($ranges['v6']) ? $ranges['v6'] : []);
        $hex = bin2hex($bin);
        $lo = 0;
        $hi = count($list) - 1;
        while ($lo <= $hi) {
            $mid = intdiv($lo + $hi, 2);
            if (strcmp($hex, $list[$mid][0]) < 0) {
                $hi = $mid - 1;
            } elseif (strcmp($hex, $list[$mid][1]) > 0) {
                $lo = $mid + 1;
            } else {
                return true;
            }
        }
        return false;
    }

    /** 設定の「日本以外から許可する IP」（1 行に 1 つ、IP または CIDR）に $ip が含まれるか */
    public function is_country_allowlisted($ip, $allowText) {
        foreach (preg_split('/\r?\n/', (string)$allowText) as $line) {
            $line = trim($line);
            if ($line === '') continue;
            if (strpos($line, '/') !== false ? $this->ip_in_cidr($ip, $line) : @inet_pton($line) === @inet_pton($ip)) {
                return true;
            }
        }
        return false;
    }

    /**
     * 日本以外からのアクセスを通してよいか。止めるのは日本の範囲を取得済みで、かつ日本と判定できなかったときだけ
     * （範囲がない・IP が取れない＝判定できないときは通す。誤って管理者を締め出さないため）。
     */
    public function is_country_access_allowed($ip, $allowText) {
        if ($ip === '') return true;
        $server_addr = hikosachi_server_value('SERVER_ADDR');
        if ($server_addr !== '' && @inet_pton($server_addr) === @inet_pton($ip)) return true; // サイト自身からの接続
        if ($this->is_country_allowlisted($ip, $allowText)) return true;
        return $this->is_japan_ip($ip) !== false;
    }

    /**
     * 管理画面（wp-admin）とログイン画面（wp-login.php）への日本以外からのアクセスを 403 にする（v3.5.0〜）。
     * 呼び出し側で「設定で有効・API キーあり・HIKOSACHI_DISABLE_COUNTRY_LIMIT 未定義」を確かめてから呼ぶ。
     * admin-ajax.php・admin-post.php・REST API はサイトの表側の機能（フォーム・検索・決済連携等）も使うので対象外。
     */
    public function check_country_access($allowText) {
        if ((defined('WP_CLI') && WP_CLI) || (defined('DOING_CRON') && DOING_CRON) || (defined('DOING_AJAX') && DOING_AJAX)) {
            return;
        }
        $script = basename(hikosachi_server_value('SCRIPT_NAME'));
        if ($script === 'admin-post.php') return;
        // パスワード保護された記事のパスワード入力は訪問者が使うので止めない
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Only compared with a fixed value to skip the check; WordPress core verifies the request itself.
        $action = isset($_REQUEST['action']) ? sanitize_key(wp_unslash($_REQUEST['action'])) : '';
        if ($script === 'wp-login.php' && $action === 'postpass') return;

        $ip = $this->get_client_ip();
        if ($this->is_country_access_allowed($ip, $allowText)) return;

        // 海外の方にも読めるよう、サイトの言語の文に英語を添える（英語のサイトでは同じ文を 2 回出さない）
        $message = __('This page is only available from Japan.', 'hikosachi-protector');
        $english = 'This page is only available from Japan.';
        hikosachi_forbidden($message === $english ? $message : $message . ' / ' . $english);
    }

    /**
     * 通報（API キーがあるサイトのみ）。v3.8.0〜はその場では送らず、「種類|IP」ごとに回数を数えて貯め、
     * 毎時の更新で flush_reports() がまとめて送る（1 件ずつだと 1 日 2 万件を超えるサイトがあり、
     * ホスティング側で送信元が遮断されたため）。貯めるのは IP・種類・回数・最後の URL と UA・時刻だけ。
     * 同時に来たリクエストどうしで回数が少し数え漏れることがある（正確な回数は要らないので許容する）。
     */
    public function send_report($ip, $type) {
        if (empty($this->token) || $ip === '') return; // キーなしユーザーは送信不可

        $queue = get_option(self::REPORT_QUEUE_KEY, []);
        $queue = is_array($queue) ? $queue : [];
        $id = $type . '|' . $ip;
        if (isset($queue[$id])) {
            // これ以上数えても hikosachi.com では保存されない。攻撃が続く間の書き込みを省く
            if ((int)$queue[$id]['count'] >= self::REPORT_COUNT_MAX) return;
            $queue[$id]['count'] = (int)$queue[$id]['count'] + 1;
        } else {
            if (count($queue) >= self::REPORT_QUEUE_MAX) return;
            $queue[$id] = ['ip' => $ip, 'type' => $type, 'count' => 1];
        }
        // REQUEST_URI はサブディレクトリ（/blog 等）を含むので、home_url() の後ろに足すと
        // /blog/blog/... と二重になる。scheme + host（+ port）だけを home_url() から取る。
        $queue[$id]['url'] = substr($this->site_origin() . hikosachi_server_value('REQUEST_URI'), 0, 512);
        $queue[$id]['ua'] = substr(hikosachi_server_value('HTTP_USER_AGENT'), 0, 255);
        $queue[$id]['at'] = time();
        update_option(self::REPORT_QUEUE_KEY, $queue, false);
    }

    /**
     * 貯めた通報をまとめて送る（v3.8.0〜。毎時の更新と予備の更新から呼ぶ）。
     * 通信の失敗・サーバーの一時的な失敗のときは貯めに戻し、次回にまとめて送る。24 時間より古いものは送らない。
     * @return string 'ok' / 'empty' / 'invalid_key'（捨てた）/ 'rejected'（形が違う。捨てた）/ 'error'（次回に再送）
     */
    public function flush_reports() {
        if (empty($this->token)) {
            // キーを外したサイトでは送らないので、貯めた分も残さない
            delete_option(self::REPORT_QUEUE_KEY);
            delete_option(self::REPORT_SENDING_KEY);
            return 'empty';
        }
        $queue = get_option(self::REPORT_QUEUE_KEY, []);
        $queue = is_array($queue) ? $queue : [];
        // 前回、送り終える前に処理が止まった分（タイムアウト等）があれば一緒に送る
        $sending = get_option(self::REPORT_SENDING_KEY, []);
        $sending = is_array($sending) ? $sending : [];
        if (!$queue && !$sending) return 'empty';
        // 送る分を「送信中」に移してから貯めを消す：送っている間に検知した通報は新しい貯めに入る
        $items = array_merge(array_values($sending), array_values($queue));
        update_option(self::REPORT_SENDING_KEY, $items, false);
        delete_option(self::REPORT_QUEUE_KEY);

        $result = $this->send_report_items($items);
        delete_option(self::REPORT_SENDING_KEY);
        return $result;
    }

    private function send_report_items(array $items) {
        $now = time();
        $reports = [];
        foreach ($items as $r) {
            if (!is_array($r) || empty($r['ip']) || empty($r['type']) || $now - (int)($r['at'] ?? 0) > DAY_IN_SECONDS) continue;
            $reports[] = [
                'ip' => (string)$r['ip'],
                'type' => (string)$r['type'],
                'count' => max(1, (int)$r['count']),
                'url' => (string)($r['url'] ?? ''),
                'ua' => (string)($r['ua'] ?? ''),
                'at' => (int)$r['at'],
            ];
        }
        if (!$reports) return 'empty';

        $response = self::remote('POST', self::REPORT_URL, [
            'body' => wp_json_encode(['key' => $this->token, 'reports' => $reports]),
            'headers' => ['Content-Type' => 'application/json'],
            'timeout' => 15,
            'user-agent' => self::user_agent(),
        ]);
        $code = is_wp_error($response) ? 0 : (int)wp_remote_retrieve_response_code($response);
        if ($code === 200) return 'ok';
        if ($code === 403 && self::is_api_json($response)) return 'invalid_key';
        // report.php が断った（形が違う・大きすぎる）ものは送り直しても同じ。WAF 等が返した 400/413 は次回に送る
        if (($code === 400 || $code === 413) && self::is_api_json($response)) return 'rejected';
        $this->requeue_reports($reports);
        return 'error';
    }

    /** 送れなかった通報を、その間に貯まった分と合わせて戻す */
    private function requeue_reports(array $reports) {
        $queue = get_option(self::REPORT_QUEUE_KEY, []);
        $queue = is_array($queue) ? $queue : [];
        foreach ($reports as $r) {
            $id = $r['type'] . '|' . $r['ip'];
            if (isset($queue[$id])) {
                $queue[$id]['count'] = min(self::REPORT_COUNT_MAX, (int)$queue[$id]['count'] + $r['count']);
            } elseif (count($queue) < self::REPORT_QUEUE_MAX) {
                $queue[$id] = $r;
            }
        }
        update_option(self::REPORT_QUEUE_KEY, $queue, false);
    }

    /**
     * hikosachi.com への通信（v3.8.0〜）。通信の失敗か、API の JSON でない 403（ホスティングの WAF 等が
     * IPv6 の送信元を遮断した等）のときは、IPv4 に限定して 1 回だけやり直す。宛先と証明書の確認は変わらない。
     * curl を使えない環境ではやり直さない（IPv4 に限定できないため）。
     */
    private static function remote($method, $url, array $args) {
        $response = $method === 'POST' ? wp_remote_post($url, $args) : wp_remote_get($url, $args);
        if (!self::blocked_before_api($response) || !function_exists('curl_init') || !defined('CURL_IPRESOLVE_V4')) {
            return $response;
        }
        $force_v4 = function ($handle, $parsed_args, $request_url) {
            if (wp_parse_url($request_url, PHP_URL_HOST) === self::API_HOST) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_setopt -- Only sets the IP version on the handle WordPress created for this request (http_api_curl); there is no WordPress API for it.
                curl_setopt($handle, CURLOPT_IPRESOLVE, CURL_IPRESOLVE_V4);
            }
        };
        add_action('http_api_curl', $force_v4, 10, 3);
        $retry = $method === 'POST' ? wp_remote_post($url, $args) : wp_remote_get($url, $args);
        remove_action('http_api_curl', $force_v4, 10);
        return $retry;
    }

    private static function blocked_before_api($response) {
        // タイムアウトはやり直さない（サーバーが受け付け済みのことがあり、通報が二重に保存されるため）
        if (is_wp_error($response)) return !preg_match('/cURL error 28|timed out/i', $response->get_error_message());
        return (int)wp_remote_retrieve_response_code($response) === 403 && !self::is_api_json($response);
    }

    /** hikosachi.com の API が返した JSON か（API の 403 は必ず JSON の本文を返す） */
    private static function is_api_json($response) {
        return is_array(json_decode(wp_remote_retrieve_body($response), true));
    }

    /**
     * インストール済みのプラグイン/テーマの一覧を送る（v3.4.0〜。「脆弱性のお知らせを受け取る」を有効にした場合のみ呼ばれる）。
     * Hikosachi 側で脆弱性データベースと照合し、影響があればメールとマイページで知らせる。
     * 送るのはサイトの構成情報（slug・版・有効/無効、WordPress と PHP の版、サイト URL）だけで、訪問者や会員の情報は含まない。
     * @return bool 受け付けられたら true
     */
    public function send_inventory() {
        if (empty($this->token)) return false;

        update_option(self::INVENTORY_ATTEMPT_KEY, time(), false); // 失敗しても予備の送信を連続させないため
        $body = array_merge(['key' => $this->token], self::collect_inventory());
        $response = self::remote('POST', self::INVENTORY_URL, [
            'body' => wp_json_encode($body),
            'headers' => ['Content-Type' => 'application/json'],
            'timeout' => 15,
            'user-agent' => self::user_agent(),
        ]);
        if (is_wp_error($response)) {
            return false;
        }
        $ok = wp_remote_retrieve_response_code($response) === 200;
        if ($ok) update_option(self::INVENTORY_TIME_KEY, time(), false);
        return $ok;
    }

    /**
     * 送る中身。プラグインの slug はフォルダ名（1 ファイルだけのプラグインはファイル名）で、
     * 脆弱性データベース（Wordfence）の slug と同じ。
     */
    public static function collect_inventory() {
        if (!function_exists('get_plugins')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }
        $plugins = [];
        foreach (get_plugins() as $file => $data) {
            $dir = dirname($file);
            $plugins[] = [
                'slug' => $dir === '.' ? basename($file, '.php') : $dir,
                'version' => isset($data['Version']) ? $data['Version'] : '',
                'active' => is_plugin_active($file),
            ];
        }
        $themes = [];
        $activeThemes = [get_stylesheet(), get_template()];
        foreach (wp_get_themes() as $slug => $theme) {
            $themes[] = [
                'slug' => $slug,
                'version' => $theme->get('Version'),
                'active' => in_array($slug, $activeThemes, true),
            ];
        }
        $data = [
            'site_url' => home_url(),
            'wp_version' => get_bloginfo('version'),
            'php_version' => PHP_VERSION,
            'plugin_version' => defined('HIKOSACHI_PROTECTOR_VERSION') ? HIKOSACHI_PROTECTOR_VERSION : '',
            'plugins' => $plugins,
            'themes' => $themes,
        ];
        // v3.9.0〜：「確認結果の件数を Hikosachi に送る」を選んだときだけ、ファイルと管理者の確認の件数を付ける（名前は送らない）
        if (function_exists('hikosachi_integrity_share_enabled') && hikosachi_integrity_share_enabled()) {
            $counts = hikosachi_integrity_counts(get_option(HIKOSACHI_INTEGRITY_RESULT));
            if ($counts !== null) $data['integrity'] = $counts;
        }
        return $data;
    }

    /**
     * hikosachi.com はこの形式（「Hikosachi-WP/版; home_url()」）でサイトを見分け、契約のサイト数を数える
     * （hikosachi.com の lib/SiteRegistry.php）。形式を変えるときはサーバー側も直す。
     */
    private static function user_agent() {
        return 'Hikosachi-WP/' . HIKOSACHI_PROTECTOR_VERSION . '; ' . home_url();
    }

    /**
     * サイトの scheme://host[:port]（パスなし）。Host ヘッダーは偽装できるので home_url() の設定値から取る。
     */
    private function site_origin() {
        $p = wp_parse_url(home_url());
        if (empty($p['host'])) return home_url();
        return ($p['scheme'] ?? 'https') . '://' . $p['host'] . (isset($p['port']) ? ':' . $p['port'] : '');
    }

    // Cloudflare のエッジ（逆プロキシ）の公式レンジ。https://www.cloudflare.com/ips-v4 / ips-v6（2026-10 時点）
    const CLOUDFLARE_CIDRS = [
        '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18',
        '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22', '198.41.128.0/17',
        '162.158.0.0/15', '104.16.0.0/13', '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
        '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32', '2405:8100::/32',
        '2a06:98c0::/29', '2c0f:f248::/32',
    ];

    /**
     * CF-Connecting-IP を信頼してよい接続か。接続元（REMOTE_ADDR）が Cloudflare のエッジ、
     * またはプライベート/ループバック（同じ環境内のリバースプロキシ）の場合だけ true。
     * それ以外は Cloudflare を通らない直接接続なので、ヘッダは攻撃者が自由に付けられる
     * （遮断リストに載った IP がヘッダ 1 つで遮断をすり抜けられる）。
     */
    private function trust_cf_header($remote) {
        if (stripos((string)$remote, '::ffff:') === 0 && filter_var(substr($remote, 7), FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) $remote = substr($remote, 7);
        if (filter_var($remote, FILTER_VALIDATE_IP) === false) return false;
        if (filter_var($remote, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) return true;
        foreach (self::CLOUDFLARE_CIDRS as $cidr) {
            if ($this->ip_in_cidr($remote, $cidr)) return true;
        }
        return false;
    }

    private function ip_in_cidr($ip, $cidr) {
        list($subnet, $bits) = explode('/', $cidr, 2);
        $ipB = @inet_pton($ip);
        $subB = @inet_pton($subnet);
        if ($ipB === false || $subB === false || strlen($ipB) !== strlen($subB)) return false;
        $bits = (int)$bits;
        $bytes = intdiv($bits, 8);
        $rem = $bits % 8;
        if ($bytes && strncmp($ipB, $subB, $bytes) !== 0) return false;
        if ($rem) {
            $mask = (0xff << (8 - $rem)) & 0xff;
            if ((ord($ipB[$bytes]) & $mask) !== (ord($subB[$bytes]) & $mask)) return false;
        }
        return true;
    }

    public function get_client_ip() {
        $candidates = [];
        $remote = hikosachi_server_value('REMOTE_ADDR');

        // Cloudflare 配下では実訪問者 IP。ただし Cloudflare（または内部プロキシ）経由の接続のときだけ使う。
        $cf = hikosachi_server_value('HTTP_CF_CONNECTING_IP');
        if ($cf !== '' && $this->trust_cf_header($remote)) {
            $candidates[] = trim($cf);
        }
        // X-Forwarded-For は攻撃者が任意に設定でき、そのまま信頼すると
        // 任意 IP を通報・遮断させられる。信頼できるプロキシ構成のサイトのみ
        // wp-config.php で define('HIKOSACHI_TRUST_XFF', true) して有効化する。
        $xff = hikosachi_server_value('HTTP_X_FORWARDED_FOR');
        if (defined('HIKOSACHI_TRUST_XFF') && HIKOSACHI_TRUST_XFF && $xff !== '') {
            $candidates[] = trim(explode(',', $xff)[0]);
        }
        $candidates[] = $remote;

        foreach ($candidates as $ip) {
            $validated = filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE);
            if ($validated !== false) {
                return $validated;
            }
        }

        return '';
    }
}
