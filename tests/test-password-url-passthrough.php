<?php

if ( isset( $argv[1] ) && $argv[1] === '--child' ) {
    define( 'ABSPATH', $argv[2] . DIRECTORY_SEPARATOR );
    define( 'WPINC', 'wp-includes' );
    define( 'DAY_IN_SECONDS', 86400 );
    define( 'COOKIEHASH', 'test-hash' );
    define( 'COOKIEPATH', '/' );
    define( 'COOKIE_DOMAIN', '' );

    $scenario = $argv[3];
    $GLOBALS['test_post'] = (object) array( 'post_password' => 'correct-password' );
    $GLOBALS['test_calls'] = array( 'hook' => null, 'redirect' => null );

    function add_action( $hook, $callback ) {
        $GLOBALS['test_calls']['hook'] = $hook;
        $GLOBALS['test_callback'] = $callback;
    }

    function get_post() {
        return $GLOBALS['test_post'];
    }

    function sanitize_text_field( $value ) {
        return $value;
    }

    function wp_unslash( $value ) {
        return $value;
    }

    function apply_filters( $hook, $value ) {
        return $value;
    }

    function is_ssl() {
        return false;
    }

    function remove_query_arg( $key ) {
        return $key === 'pw'
            ? 'https://example.test/page/?keep=value'
            : 'https://example.test/page/?keep=value&pw=correct-password';
    }

    function wp_safe_redirect( $url ) {
        $GLOBALS['test_calls']['redirect'] = $url;
        echo json_encode( $GLOBALS['test_calls'] );
    }

    if ( $scenario !== 'no-password' ) {
        $_GET['pw'] = $scenario === 'correct-password' ? 'correct-password' : 'incorrect-password';
    }

    require __DIR__ . '/../password-url-passthrough.php';
    call_user_func( $GLOBALS['test_callback'] );
    echo json_encode( $GLOBALS['test_calls'] );
    exit;
}

$wordpress_root = tempnam( sys_get_temp_dir(), 'password-passthrough-' );
unlink( $wordpress_root );
mkdir( $wordpress_root . '/wp-includes', 0777, true );
file_put_contents(
    $wordpress_root . '/wp-includes/class-phpass.php',
    '<?php class PasswordHash { public function __construct( $iteration_count, $portable_hashes ) {} public function HashPassword( $password ) { return "hashed:" . $password; } }'
);

$scenarios = array(
    'no-password' => null,
    'incorrect-password' => null,
    'correct-password' => 'https://example.test/page/?keep=value',
);

foreach ( $scenarios as $scenario => $expected ) {
    $output = array();
    $command = escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( __FILE__ ) . ' --child ' . escapeshellarg( $wordpress_root ) . ' ' . escapeshellarg( $scenario );
    exec( $command, $output, $exit_code );
    $result = json_decode( implode( "\n", $output ), true );

    if ( $exit_code !== 0 || ! is_array( $result ) || $result['hook'] !== 'template_redirect' || $result['redirect'] !== $expected ) {
        fwrite( STDERR, "Failed scenario: {$scenario}\n" );
        exit( 1 );
    }
}

unlink( $wordpress_root . '/wp-includes/class-phpass.php' );
rmdir( $wordpress_root . '/wp-includes' );
rmdir( $wordpress_root );
echo "All password URL passthrough tests passed.\n";
