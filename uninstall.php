<?php
/**
 * Remove everything this plugin created.
 *
 * Runs only when the site owner deletes the plugin, never on deactivation.
 * Two tables, three options and the two-factor data on every account.
 *
 * @package LynbroLoginGuard
 */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

/**
 * Drop one site's options, tables and per-account data.
 *
 * @return void
 */
function lynbro_login_guard_uninstall_site() {
	global $wpdb;

	delete_option( 'lynbro_login_guard_options' );
	delete_option( 'lynbro_login_guard_own_settings' );
	delete_option( 'lynbro_login_guard_version' );
	delete_option( 'lynbro_login_guard_lla_done' );

	foreach ( array( 'lynbro_login_guard_log', 'lynbro_login_guard_blocks' ) as $suffix ) {
		$table = $wpdb->prefix . $suffix;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- own table name, no user input; there is no core API for dropping a table.
		$wpdb->query( $wpdb->prepare( "DROP TABLE IF EXISTS %i", $table ) );
	}

	foreach ( array(
		'lynbro_lg_totp_secret',
		'lynbro_lg_totp_enabled',
		'lynbro_lg_totp_last_step',
		'lynbro_lg_backup_codes',
		'lynbro_lg_login_nonce',
	) as $meta_key ) {
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- delete_metadata() with $delete_all is the core API for exactly this and takes no cache hit worth avoiding here.
		delete_metadata( 'user', 0, $meta_key, '', true );
	}

	wp_clear_scheduled_hook( 'lynbro_login_guard_prune' );
}

if ( is_multisite() ) {
	delete_site_option( 'lynbro_login_guard_network_options' );
	foreach ( get_sites( array( 'fields' => 'ids', 'number' => 0 ) ) as $lynbro_login_guard_blog_id ) {
		switch_to_blog( $lynbro_login_guard_blog_id );
		lynbro_login_guard_uninstall_site();
		restore_current_blog();
	}
} else {
	lynbro_login_guard_uninstall_site();
}
