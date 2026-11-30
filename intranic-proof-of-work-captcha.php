<?php
/**
 * Plugin Name:       InTraniC Proof of Work Captcha
 * Plugin URI:        https://github.com/InTraniC/yl-captcha
 * Description:       Self-hosted proof-of-work captcha for comments, registration, login and Contact Form 7. No external service, no cookies, no tracking, GDPR-friendly.
 * Version:           1.0.0
 * Requires at least: 6.0
 * Requires PHP:      8.0
 * Author:            Yannic Lange, YL Web Dev
 * Author URI:        https://yl-web.dev
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       intranic-proof-of-work-captcha
 */

declare(strict_types=1);

if (!defined('ABSPATH')) exit;

final class Intrpow_Captcha {
    const VERSION  = '1.0.0';
    const OPTION   = 'intrpow_captcha';
    const TTL      = 900;   // challenge valid for 15 minutes
    const NS       = 'intrpow/v1';

    private static ?Intrpow_Captcha $instance = null;
    private array $opt;

    public static function instance(): self { return self::$instance ??= new self(); }

    private function __construct() {
        $this->opt = wp_parse_args((array) get_option(self::OPTION, []), self::defaults());
        if ($this->opt['secret'] === '') { // z. B. nach Netzwerk-Aktivierung in Multisite: Schlüssel je Site beim ersten Laden erzeugen
            $this->opt['secret'] = bin2hex(random_bytes(32)); update_option(self::OPTION, $this->opt);
        }
        add_action('rest_api_init', [$this, 'rest']);
        add_action('wp_enqueue_scripts', [$this, 'assets']);
        add_action('login_enqueue_scripts', [$this, 'assets']);
        add_action('admin_menu', [$this, 'menu']);
        add_action('admin_init', [$this, 'settings']);
        add_shortcode('intrpow_captcha', fn() => $this->widget());

        if ($this->opt['comments']) {
            add_action('comment_form_after_fields', [$this, 'print_widget']);
            add_action('comment_form_logged_in_after', [$this, 'print_widget']);
            add_filter('preprocess_comment', [$this, 'check_comment']);
        }
        if ($this->opt['register']) {
            add_action('register_form', [$this, 'print_widget']);
            add_filter('registration_errors', [$this, 'check_register']);
        }
        if ($this->opt['login']) {
            add_action('login_form', [$this, 'print_widget']);
            add_filter('authenticate', [$this, 'check_login'], 30, 3);
        }
        if ($this->opt['cf7'] && defined('WPCF7_VERSION')) {
            add_filter('wpcf7_form_elements', fn(string $html) => preg_replace('/(<input[^>]*type="submit")/i', $this->widget() . '$1', $html, 1));
            add_filter('wpcf7_spam', fn(bool $spam) => $spam || !$this->verify(), 5);
        }
        if ($this->opt['lostpassword']) {
            add_action('lostpassword_form', [$this, 'print_widget']);
            add_action('lostpassword_post', [$this, 'check_lostpassword']);
        }
    }

    public static function defaults(): array {
        return ['comments' => 1, 'register' => 1, 'login' => 0, 'lostpassword' => 1, 'cf7' => 1, 'difficulty' => 50000, 'secret' => ''];
    }

    public static function activate(): void {
        $o = wp_parse_args((array) get_option(self::OPTION, []), self::defaults());
        if ($o['secret'] === '') { $o['secret'] = bin2hex(random_bytes(32)); update_option(self::OPTION, $o); }
    }

    /* ---------- Challenge ---------- */

    public function rest(): void {
        register_rest_route(self::NS, '/challenge', ['methods' => 'GET', 'callback' => [$this, 'challenge'], 'permission_callback' => '__return_true']);
    }

    public function challenge(): WP_REST_Response {
        if (random_int(1, 25) === 1) { // abgelaufene Einmal-Marker gelegentlich entfernen
            global $wpdb;
            $wpdb->query($wpdb->prepare("DELETE FROM {$wpdb->options} WHERE option_name LIKE %s AND option_value < %s", $wpdb->esc_like('intrpow_used_') . '%', (string) (time() - self::TTL))); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
        }
        $expires   = time() + self::TTL;
        $salt      = bin2hex(random_bytes(12)) . '.' . $expires;
        $max       = (int) $this->opt['difficulty'];
        $number    = random_int(0, $max);
        $challenge = hash('sha256', $salt . $number);
        $signature = hash_hmac('sha256', $challenge, $this->opt['secret']);
        $r = new WP_REST_Response(['algorithm' => 'SHA-256', 'salt' => $salt, 'challenge' => $challenge, 'signature' => $signature, 'maxnumber' => $max]);
        $r->header('Cache-Control', 'no-store');
        return $r;
    }

    /** Verifies the solved challenge from a submitted form. Replay-safe. */
    public function verify(?array $post = null): bool {
        $post ??= $_POST; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- signed single-use token, see below
        // No nonce here on purpose: the HMAC signature issued by this server is the integrity check
        // (a nonce would break caching of the form page and is not needed for a single-use token).
        // phpcs:disable WordPress.Security.NonceVerification.Missing
        $f = static fn(string $k): string => isset($post[$k]) ? sanitize_text_field(wp_unslash((string) $post[$k])) : '';
        $salt = $f('intrpow_salt'); $num = $f('intrpow_number'); $chal = $f('intrpow_challenge'); $sig = $f('intrpow_signature');
        // phpcs:enable
        $exp  = (int) (explode('.', $salt)[1] ?? 0);
        if ($salt === '' || !ctype_digit($num) || $exp < time()) return false;
        if (!hash_equals(hash_hmac('sha256', $chal, $this->opt['secret']), $sig)) return false;
        if (!hash_equals($chal, hash('sha256', $salt . $num))) return false;
        // Jede gelöste Challenge nur einmal: add_option() ist dank UNIQUE-Index auf option_name atomar,
        // gleichzeitige Requests mit derselben Lösung scheitern bis auf den ersten.
        $key = 'intrpow_used_' . substr($chal, 0, 40);
        if (!add_option($key, (string) time(), '', false)) return false;
        return true;
    }

    /* ---------- Widget ---------- */

    public function widget(): string {
        return '<div class="intrpow-captcha" data-endpoint="' . esc_url(rest_url(self::NS . '/challenge')) . '" aria-live="polite">'
             . '<input type="hidden" name="intrpow_salt"><input type="hidden" name="intrpow_number"><input type="hidden" name="intrpow_challenge"><input type="hidden" name="intrpow_signature">'
             . '<span class="intrpow-captcha__status">' . esc_html__('Checking that you are not a bot …', 'intranic-proof-of-work-captcha') . '</span></div>';
    }
    public function print_widget(): void { echo wp_kses($this->widget(), ['div' => ['class' => [], 'data-endpoint' => [], 'aria-live' => []], 'input' => ['type' => [], 'name' => []], 'span' => ['class' => []]]); }

    public function assets(): void {
        wp_enqueue_script('intrpow-captcha', plugins_url('assets/intrpow-captcha.js', __FILE__), [], self::VERSION, ['in_footer' => true, 'strategy' => 'defer']);
        wp_enqueue_style('intrpow-captcha', plugins_url('assets/intrpow-captcha.css', __FILE__), [], self::VERSION);
        wp_localize_script('intrpow-captcha', 'intrpowCaptchaI18n', [
            'solving' => __('Checking that you are not a bot …', 'intranic-proof-of-work-captcha'),
            'ok'      => __('Verified. You can submit the form.', 'intranic-proof-of-work-captcha'),
            'error'   => __('Verification failed. Please reload the page.', 'intranic-proof-of-work-captcha'),
        ]);
    }

    /* ---------- Form hooks ---------- */

    public function check_comment(array $data): array {
        if (!current_user_can('moderate_comments') && !$this->verify()) {
            wp_die(esc_html__('Captcha verification failed. Please go back and try again.', 'intranic-proof-of-work-captcha'), esc_html__('Comment blocked', 'intranic-proof-of-work-captcha'), ['response' => 403, 'back_link' => true]);
        }
        return $data;
    }
    public function check_register(WP_Error $errors): WP_Error {
        if (!$this->verify()) $errors->add('intrpow_captcha', __('<strong>Error:</strong> Captcha verification failed.', 'intranic-proof-of-work-captcha'));
        return $errors;
    }
    public function check_login($user, string $username, string $password) {
        $method = isset($_SERVER['REQUEST_METHOD']) ? sanitize_text_field(wp_unslash((string) $_SERVER['REQUEST_METHOD'])) : '';
        if ($method !== 'POST' || $username === '') return $user; // only real submissions
        if (defined('XMLRPC_REQUEST') || defined('REST_REQUEST') || (defined('DOING_AJAX') && DOING_AJAX)) return $user;
        if (!$this->verify()) return new WP_Error('intrpow_captcha', __('<strong>Error:</strong> Captcha verification failed.', 'intranic-proof-of-work-captcha'));
        return $user;
    }
    public function check_lostpassword(WP_Error $errors): void {
        if (!$this->verify()) $errors->add('intrpow_captcha', __('<strong>Error:</strong> Captcha verification failed.', 'intranic-proof-of-work-captcha'));
    }

    /* ---------- Settings ---------- */

    public function menu(): void {
        add_options_page('InTraniC Proof of Work Captcha', 'PoW Captcha', 'manage_options', 'intranic-proof-of-work-captcha', [$this, 'page']);
    }
    public function settings(): void {
        register_setting('intrpow_captcha', self::OPTION, ['sanitize_callback' => function ($in) {
            $o = $this->opt;
            foreach (['comments', 'register', 'login', 'lostpassword', 'cf7'] as $k) $o[$k] = empty($in[$k]) ? 0 : 1;
            $o['difficulty'] = max(5000, min(500000, (int) ($in['difficulty'] ?? 50000)));
            return $o;
        }]);
    }
    public function page(): void {
        $o = $this->opt; ?>
        <div class="wrap"><h1>InTraniC Proof of Work Captcha</h1>
        <p><?php esc_html_e('A proof-of-work captcha: the visitor\'s browser solves a small puzzle in the background, bots have to spend CPU time for every submission. No external service, no cookies, no personal data leaves your server.', 'intranic-proof-of-work-captcha'); ?></p>
        <form method="post" action="options.php"><?php settings_fields('intrpow_captcha'); ?>
        <table class="form-table" role="presentation">
          <tr><th scope="row"><?php esc_html_e('Protect', 'intranic-proof-of-work-captcha'); ?></th><td>
            <?php foreach (['comments' => __('Comment form', 'intranic-proof-of-work-captcha'), 'register' => __('Registration form', 'intranic-proof-of-work-captcha'), 'lostpassword' => __('Lost password form', 'intranic-proof-of-work-captcha'), 'login' => __('Login form (adds ~1 s to every login)', 'intranic-proof-of-work-captcha'), 'cf7' => __('Contact Form 7', 'intranic-proof-of-work-captcha')] as $k => $label): ?>
              <label><input type="checkbox" name="<?php echo esc_attr(self::OPTION . "[$k]"); ?>" value="1" <?php checked($o[$k]); ?>> <?php echo esc_html($label); ?></label><br>
            <?php endforeach; ?></td></tr>
          <tr><th scope="row"><label for="intrpow_diff"><?php esc_html_e('Difficulty', 'intranic-proof-of-work-captcha'); ?></label></th><td>
            <input type="number" id="intrpow_diff" name="<?php echo esc_attr(self::OPTION . '[difficulty]'); ?>" value="<?php echo (int) $o['difficulty']; ?>" min="5000" max="500000" step="5000">
            <p class="description"><?php esc_html_e('Maximum number the browser has to search. 50,000 takes about 0.2–1 s on a phone. Raise it if spam still gets through.', 'intranic-proof-of-work-captcha'); ?></p></td></tr>
          <tr><th scope="row"><?php esc_html_e('Other forms', 'intranic-proof-of-work-captcha'); ?></th><td><code>[intrpow_captcha]</code> <?php esc_html_e('inside any form, then verify with', 'intranic-proof-of-work-captcha'); ?> <code>Intrpow_Captcha::instance()->verify($_POST)</code></td></tr>
        </table><?php submit_button(); ?></form></div><?php
    }
}

register_activation_hook(__FILE__, ['Intrpow_Captcha', 'activate']);
add_action('plugins_loaded', ['Intrpow_Captcha', 'instance']);
