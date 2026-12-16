<?php
/**
 * WP-CLI commands.
 *
 * These exist for the moment somebody cannot open the browser side of the site
 * at all. Everything here is also on a screen; nothing is CLI-only.
 *
 * @package LynbroLoginGuard
 */

defined( 'ABSPATH' ) || exit;

if ( ! defined( 'WP_CLI' ) || ! WP_CLI ) {
	return;
}

/**
 * Manage the sign-in guards from the command line.
 */
class Lynbro_Login_Guard_CLI {

	/**
	 * Print the address the sign-in page currently answers on.
	 *
	 * ## EXAMPLES
	 *
	 *     wp lynbro-login-guard url
	 *
	 * @return void
	 */
	public function url() {
		$facts = lynbro_login_guard_recovery_facts();
		WP_CLI::line( $facts['login_url'] );
		if ( $facts['disabled_by_constant'] ) {
			WP_CLI::warning( 'LYNBRO_LOGIN_GUARD_DISABLE is set in wp-config.php, so every guard in this plugin is switched off.' );
		}
	}

	/**
	 * Move the sign-in page to a new address.
	 *
	 * ## OPTIONS
	 *
	 * <slug>
	 * : The new address, relative to the site root. For example: indgang
	 *
	 * ## EXAMPLES
	 *
	 *     wp lynbro-login-guard slug indgang
	 *
	 * @param array<int,string> $args Positional arguments.
	 * @return void
	 */
	public function slug( $args ) {
		$slug    = lynbro_login_guard_sanitize_slug( isset( $args[0] ) ? $args[0] : '' );
		$problem = lynbro_login_guard_slug_problem( $slug );
		if ( '' !== $problem ) {
			WP_CLI::error( $problem );
		}

		$options               = lynbro_login_guard_options();
		$options['login_slug'] = $slug;
		$options['hide_login'] = 1;
		update_option( LYNBRO_LOGIN_GUARD_OPTION, $options );
		lynbro_login_guard_flush_options_cache();

		WP_CLI::success( 'The sign-in page is now at ' . lynbro_login_guard_login_url() );
	}

	/**
	 * Put the sign-in page back at wp-login.php. Nothing else is changed.
	 *
	 * ## EXAMPLES
	 *
	 *     wp lynbro-login-guard off
	 *
	 * @return void
	 */
	public function off() {
		$options               = lynbro_login_guard_options();
		$options['hide_login'] = 0;
		update_option( LYNBRO_LOGIN_GUARD_OPTION, $options );
		lynbro_login_guard_flush_options_cache();

		WP_CLI::success( 'The sign-in page is back at ' . site_url( 'wp-login.php' ) . '. Your settings are untouched.' );
	}

	/**
	 * Lift a lockout on an address or a username.
	 *
	 * ## OPTIONS
	 *
	 * <subject>
	 * : The address or username currently held out.
	 *
	 * [--type=<type>]
	 * : ip or user. Guessed from the subject when not given.
	 *
	 * ## EXAMPLES
	 *
	 *     wp lynbro-login-guard unblock 203.0.113.10
	 *     wp lynbro-login-guard unblock mette --type=user
	 *
	 * @param array<int,string>    $args       Positional arguments.
	 * @param array<string,string> $assoc_args Flags.
	 * @return void
	 */
	public function unblock( $args, $assoc_args ) {
		$subject = isset( $args[0] ) ? (string) $args[0] : '';
		if ( '' === $subject ) {
			WP_CLI::error( 'Give an address or a username.' );
		}
		$type = isset( $assoc_args['type'] )
			? (string) $assoc_args['type']
			: ( filter_var( $subject, FILTER_VALIDATE_IP ) ? 'ip' : 'user' );

		lynbro_login_guard_unblock( $type, $subject );
		WP_CLI::success( sprintf( '%s is no longer held out, and its failure count has been cleared.', $subject ) );
	}

	/**
	 * Switch two-factor sign-in off for one account.
	 *
	 * ## OPTIONS
	 *
	 * <user>
	 * : Username, e-mail address or numeric id.
	 *
	 * ## EXAMPLES
	 *
	 *     wp lynbro-login-guard 2fa-off mette
	 *
	 * @param array<int,string> $args Positional arguments.
	 * @return void
	 * @subcommand 2fa-off
	 */
	public function two_factor_off( $args ) {
		$who  = isset( $args[0] ) ? (string) $args[0] : '';
		$user = is_numeric( $who ) ? get_user_by( 'id', (int) $who ) : get_user_by( 'login', $who );
		if ( ! $user ) {
			$user = get_user_by( 'email', $who );
		}
		if ( ! $user ) {
			WP_CLI::error( 'No such account.' );
		}
		lynbro_login_guard_disable_2fa( $user->ID, 0 );
		WP_CLI::success( sprintf( 'Two-factor sign-in is off for %s. They can set it up again from their profile.', $user->user_login ) );
	}

	/**
	 * Copy the settings, lists and running lockouts of Limit Login Attempts.
	 *
	 * Works for the original Limit Login Attempts and for Limit Login Attempts
	 * Reloaded. Nothing of theirs is changed; deactivate it afterwards.
	 *
	 * ## OPTIONS
	 *
	 * [--dry-run]
	 * : Only print what would be copied.
	 *
	 * ## EXAMPLES
	 *
	 *     wp lynbro-login-guard import-lla --dry-run
	 *     wp lynbro-login-guard import-lla
	 *
	 * @param array<int,string>    $args       Positional arguments.
	 * @param array<string,string> $assoc_args Flags.
	 * @return void
	 * @subcommand import-lla
	 */
	public function import_lla( $args, $assoc_args ) {
		if ( ! lynbro_login_guard_lla_found() ) {
			WP_CLI::error( 'Limit Login Attempts has nothing stored on this site.' );
		}
		if ( ! empty( $assoc_args['dry-run'] ) ) {
			$plan = lynbro_login_guard_lla_plan();
			foreach ( lynbro_login_guard_lla_plan_lines( $plan ) as $line ) {
				WP_CLI::line( $line );
			}
			foreach ( $plan['notes'] as $note ) {
				WP_CLI::warning( $note );
			}
			return;
		}
		$result = lynbro_login_guard_import_lla();
		if ( '' !== $result['error'] ) {
			WP_CLI::error( $result['error'] );
		}
		foreach ( $result['lines'] as $line ) {
			WP_CLI::line( $line );
		}
		foreach ( $result['notes'] as $note ) {
			WP_CLI::warning( $note );
		}
		if ( '' !== lynbro_login_guard_lla_active() ) {
			WP_CLI::warning( 'Limit Login Attempts is still active: deactivate it, or every failed sign-in is counted twice.' );
		}
		WP_CLI::success( 'Copied from Limit Login Attempts.' );
	}

	/**
	 * Show what the guards are currently doing.
	 *
	 * ## EXAMPLES
	 *
	 *     wp lynbro-login-guard status
	 *
	 * @return void
	 */
	public function status() {
		$facts  = lynbro_login_guard_recovery_facts();
		$blocks = lynbro_login_guard_active_blocks();

		WP_CLI::line( 'Sign-in address:   ' . $facts['login_url'] );
		WP_CLI::line( 'Address hidden:    ' . ( $facts['hiding'] ? 'yes' : 'no' ) );
		WP_CLI::line( 'Limiting attempts: ' . ( lynbro_login_guard_option( 'limit_attempts' ) ? 'yes' : 'no' ) );
		WP_CLI::line( 'Two-factor:        ' . ( lynbro_login_guard_option( 'twofactor' ) ? 'offered' : 'off' ) );
		WP_CLI::line( 'Active lockouts:   ' . count( $blocks ) );
		if ( $facts['disabled_by_constant'] ) {
			WP_CLI::warning( 'LYNBRO_LOGIN_GUARD_DISABLE is set in wp-config.php: every guard is switched off.' );
		}
	}
}

WP_CLI::add_command( 'lynbro-login-guard', 'Lynbro_Login_Guard_CLI' );
