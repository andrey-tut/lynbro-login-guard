<?php
/**
 * Plugin Name:       Lynbro Login Guard
 * Plugin URI:        https://plugins.lynbro.dk/lynbro-login-guard
 * Description:       Move wp-login.php to an address you choose, limit failed sign-ins and add app-based two-factor. Everything runs on your own server, every block says why, and one line in wp-config.php always gets you back in.
 * Version:           0.4.0
 * Requires at least: 6.2
 * Requires PHP:      7.4
 * Author:            Lynbro
 * Author URI:        https://lynbro.dk
 * License:           GPLv2 or later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       lynbro-login-guard
 * Domain Path:       /languages
 *
 * @package LynbroLoginGuard
 */

defined( 'ABSPATH' ) || exit;

define( 'LYNBRO_LOGIN_GUARD_VERSION', '0.4.0' );
define( 'LYNBRO_LOGIN_GUARD_FILE', __FILE__ );
define( 'LYNBRO_LOGIN_GUARD_DIR', plugin_dir_path( __FILE__ ) );
define( 'LYNBRO_LOGIN_GUARD_URL', plugin_dir_url( __FILE__ ) );
define( 'LYNBRO_LOGIN_GUARD_SLUG', 'lynbro-login-guard' );

/**
 * Cache-busting version for an asset: plugin version plus the file's mtime, so
 * an updated file is never served stale from a browser cache.
 *
 * @param string $relative_path Path relative to the plugin root.
 * @return string
 */
function lynbro_login_guard_asset_ver( $relative_path ) {
	$file  = LYNBRO_LOGIN_GUARD_DIR . ltrim( $relative_path, '/' );
	$mtime = is_readable( $file ) ? (int) filemtime( $file ) : 0;
	return $mtime ? LYNBRO_LOGIN_GUARD_VERSION . '.' . $mtime : LYNBRO_LOGIN_GUARD_VERSION;
}

require_once LYNBRO_LOGIN_GUARD_DIR . 'includes/options.php';
require_once LYNBRO_LOGIN_GUARD_DIR . 'includes/ip.php';
require_once LYNBRO_LOGIN_GUARD_DIR . 'includes/log.php';
require_once LYNBRO_LOGIN_GUARD_DIR . 'includes/lockouts.php';
require_once LYNBRO_LOGIN_GUARD_DIR . 'includes/blocks.php';
require_once LYNBRO_LOGIN_GUARD_DIR . 'includes/recovery.php';
require_once LYNBRO_LOGIN_GUARD_DIR . 'includes/geo.php';
require_once LYNBRO_LOGIN_GUARD_DIR . 'includes/slug.php';
require_once LYNBRO_LOGIN_GUARD_DIR . 'includes/attempts.php';
require_once LYNBRO_LOGIN_GUARD_DIR . 'includes/hardening.php';
require_once LYNBRO_LOGIN_GUARD_DIR . 'includes/totp.php';
require_once LYNBRO_LOGIN_GUARD_DIR . 'includes/qr.php';
require_once LYNBRO_LOGIN_GUARD_DIR . 'includes/twofactor.php';
require_once LYNBRO_LOGIN_GUARD_DIR . 'includes/integrations/antispam.php';
require_once LYNBRO_LOGIN_GUARD_DIR . 'includes/integrations/wps-hide-login.php';
require_once LYNBRO_LOGIN_GUARD_DIR . 'includes/integrations/limit-login-attempts.php';
require_once LYNBRO_LOGIN_GUARD_DIR . 'includes/cli.php';
require_once LYNBRO_LOGIN_GUARD_DIR . 'includes/lynbro-core/lynbro-shell.php';

if ( is_admin() ) {
	require_once LYNBRO_LOGIN_GUARD_DIR . 'admin/menu.php';
	require_once LYNBRO_LOGIN_GUARD_DIR . 'admin/dashboard.php';
	require_once LYNBRO_LOGIN_GUARD_DIR . 'admin/settings.php';
	require_once LYNBRO_LOGIN_GUARD_DIR . 'admin/network.php';
	require_once LYNBRO_LOGIN_GUARD_DIR . 'admin/log-page.php';
	require_once LYNBRO_LOGIN_GUARD_DIR . 'admin/profile.php';
}

/**
 * Activation: seed defaults and create the two tables.
 *
 * The login address is deliberately not moved here. A plugin that changes where
 * the sign-in page lives the moment it is activated, without being asked, is a
 * plugin that locks somebody out on a Friday afternoon.
 *
 * @param bool $network_wide Whether activation is network-wide.
 * @return void
 */
function lynbro_login_guard_activate( $network_wide = false ) {
	if ( $network_wide && is_multisite() ) {
		// One set of settings for the whole network, in force from this moment on
		// every site (the failed-sign-in limit is on by default). Sites never get
		// a copy written into them; a new site simply follows it too.
		add_site_option( LYNBRO_LOGIN_GUARD_NETWORK_OPTION, lynbro_login_guard_default_options() );
		foreach ( get_sites( array( 'fields' => 'ids', 'number' => 0 ) ) as $blog_id ) {
			switch_to_blog( $blog_id );
			lynbro_login_guard_activate_site();
			restore_current_blog();
		}
		return;
	}
	lynbro_login_guard_activate_site();
}
register_activation_hook( __FILE__, 'lynbro_login_guard_activate' );

/**
 * Per-site activation work.
 *
 * @return void
 */
function lynbro_login_guard_activate_site() {
	add_option( 'lynbro_login_guard_version', LYNBRO_LOGIN_GUARD_VERSION );

	if ( false === get_option( LYNBRO_LOGIN_GUARD_OPTION, false ) ) {
		add_option( LYNBRO_LOGIN_GUARD_OPTION, lynbro_login_guard_default_options() );
	}
	lynbro_login_guard_create_log_table();
	lynbro_login_guard_create_blocks_table();
}

/**
 * A new site on a multisite network gets the same setup.
 *
 * @param int|WP_Site $site Site id or object.
 * @return void
 */
function lynbro_login_guard_on_new_site( $site ) {
	if ( ! is_plugin_active_for_network( plugin_basename( __FILE__ ) ) ) {
		return;
	}
	switch_to_blog( is_object( $site ) ? (int) $site->blog_id : (int) $site );
	lynbro_login_guard_activate_site();
	restore_current_blog();
}
add_action( 'wp_initialize_site', 'lynbro_login_guard_on_new_site', 20 );

/**
 * Deactivation: drop the scheduled clean-up. Nothing else is touched.
 *
 * Switching the plugin off puts the sign-in page back at wp-login.php on its
 * own, because every guard reads its settings through this plugin's code. That
 * is deliberate: deactivating is the second way back in.
 *
 * @return void
 */
function lynbro_login_guard_deactivate() {
	wp_clear_scheduled_hook( 'lynbro_login_guard_prune' );
}
register_deactivation_hook( __FILE__, 'lynbro_login_guard_deactivate' );

/**
 * Keep the tables in step after an update, and make sure the clean-up is booked.
 *
 * @return void
 */
function lynbro_login_guard_maybe_upgrade() {
	if ( get_option( 'lynbro_login_guard_version' ) !== LYNBRO_LOGIN_GUARD_VERSION ) {
		lynbro_login_guard_create_log_table();
		lynbro_login_guard_create_blocks_table();
		update_option( 'lynbro_login_guard_version', LYNBRO_LOGIN_GUARD_VERSION );
	}
	if ( ! wp_next_scheduled( 'lynbro_login_guard_prune' ) ) {
		wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', 'lynbro_login_guard_prune' );
	}
}
add_action( 'admin_init', 'lynbro_login_guard_maybe_upgrade' );
add_action( 'lynbro_login_guard_prune', 'lynbro_login_guard_prune_log' );

/**
 * A "Settings" link next to Deactivate, where people look for it.
 *
 * @param array<int,string> $links Existing action links.
 * @return array<int,string>
 */
function lynbro_login_guard_action_links( $links ) {
	array_unshift(
		$links,
		sprintf(
			'<a href="%s">%s</a>',
			esc_url( admin_url( 'admin.php?page=lynbro-login-guard' ) ),
			esc_html__( 'Settings', 'lynbro-login-guard' )
		)
	);
	return $links;
}
add_filter( 'plugin_action_links_' . plugin_basename( __FILE__ ), 'lynbro_login_guard_action_links' );
