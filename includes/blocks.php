<?php
/**
 * Lockouts: who is currently held out, until when, and why.
 *
 * Kept in its own small table rather than derived from the journal on every
 * request, because this is read on every sign-in attempt and it has to be one
 * indexed lookup. Every row carries the sentence that explains it and can be
 * lifted from the screen that shows it.
 *
 * A lockout is always temporary. There is no permanent ban here and there is
 * not going to be one: a plugin that can put a site owner outside their own
 * site forever has stopped being a security tool.
 *
 * @package LynbroLoginGuard
 */

defined( 'ABSPATH' ) || exit;

/**
 * Fully-qualified lockout table name.
 *
 * @return string
 */
function lynbro_login_guard_blocks_table() {
	global $wpdb;
	return $wpdb->prefix . 'lynbro_login_guard_blocks';
}

/**
 * Create or update the lockout table.
 *
 * @return void
 */
function lynbro_login_guard_create_blocks_table() {
	global $wpdb;
	require_once ABSPATH . 'wp-admin/includes/upgrade.php';

	$table   = lynbro_login_guard_blocks_table();
	$collate = $wpdb->get_charset_collate();

	$sql = "CREATE TABLE {$table} (
		id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
		subject_type varchar(10) NOT NULL DEFAULT 'ip',
		subject varchar(200) NOT NULL DEFAULT '',
		created_at datetime NOT NULL,
		expires_at datetime NOT NULL,
		strikes smallint(6) NOT NULL DEFAULT 1,
		reason text NULL,
		PRIMARY KEY  (id),
		UNIQUE KEY subject (subject_type, subject(100)),
		KEY expires_at (expires_at)
	) {$collate};";

	dbDelta( $sql );
}

/**
 * The active lockout for a subject, if there is one.
 *
 * @param string $type    'ip' or 'user'.
 * @param string $subject The address or username.
 * @return object|null
 */
function lynbro_login_guard_block_for( $type, $subject ) {
	$subject = strtolower( trim( (string) $subject ) );
	if ( '' === $subject ) {
		return null;
	}
	global $wpdb;
	$table = lynbro_login_guard_blocks_table();
	// phpcs:disable WordPress.DB.DirectDatabaseQuery -- own table name; every value is prepared.
	$row = $wpdb->get_row(
		$wpdb->prepare(
			"SELECT * FROM %i WHERE subject_type = %s AND subject = %s AND expires_at > %s",
			$table,
			'user' === $type ? 'user' : 'ip',
			$subject,
			current_time( 'mysql', true )
		)
	);
	// phpcs:enable
	return $row ? $row : null;
}

/**
 * Start or extend a lockout.
 *
 * A repeat offender waits longer: each new lockout for the same subject
 * doubles the wait, up to the ceiling the owner set. That ceiling is a real
 * number, not a placeholder — the wait always ends.
 *
 * @param string $type    'ip' or 'user'.
 * @param string $subject The address or username.
 * @param string $reason  The sentence shown in the journal and on screen.
 * @return int Minutes the subject is held out for.
 */
function lynbro_login_guard_block( $type, $subject, $reason ) {
	$subject = strtolower( trim( (string) $subject ) );
	if ( '' === $subject ) {
		return 0;
	}
	$type = 'user' === $type ? 'user' : 'ip';

	$base    = max( 1, (int) lynbro_login_guard_option( 'lockout_minutes' ) );
	$ceiling = max( $base, (int) lynbro_login_guard_option( 'lockout_max_minutes' ) );
	$strikes = 1;

	global $wpdb;
	$table = lynbro_login_guard_blocks_table();
	// phpcs:disable WordPress.DB.DirectDatabaseQuery -- own table name; every value is prepared.
	$previous = $wpdb->get_row(
		$wpdb->prepare( "SELECT * FROM %i WHERE subject_type = %s AND subject = %s", $table, $type, $subject )
	);
	// phpcs:enable
	if ( $previous ) {
		$strikes = (int) $previous->strikes + 1;
	}

	$minutes = lynbro_login_guard_lockout_length(
		$strikes,
		$base,
		$ceiling,
		(bool) lynbro_login_guard_option( 'lockout_escalate' )
	);
	$expires = gmdate( 'Y-m-d H:i:s', time() + ( $minutes * MINUTE_IN_SECONDS ) );

	$data = array(
		'subject_type' => $type,
		'subject'      => substr( $subject, 0, 200 ),
		'created_at'   => current_time( 'mysql', true ),
		'expires_at'   => $expires,
		'strikes'      => $strikes,
		'reason'       => (string) $reason,
	);
	$format = array( '%s', '%s', '%s', '%s', '%d', '%s' );

	if ( $previous ) {
		$wpdb->update( $table, $data, array( 'id' => (int) $previous->id ), $format, array( '%d' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- own table.
	} else {
		$wpdb->insert( $table, $data, $format ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- own table.
	}

	/**
	 * Fires when a subject is locked out.
	 *
	 * @param string $type    'ip' or 'user'.
	 * @param string $subject Address or username.
	 * @param int    $minutes How long the lockout lasts.
	 * @param string $reason  The explanation shown to the owner.
	 */
	do_action( 'lynbro_login_guard_locked', $type, $subject, $minutes, $reason );

	return $minutes;
}

/**
 * Hold a subject out until a given moment.
 *
 * Used when a lockout started elsewhere (another plugin we are replacing) is
 * carried over: it keeps its own end time instead of starting a fresh one. An
 * existing lockout that ends later is left as it is.
 *
 * @param string $type    'ip' or 'user'.
 * @param string $subject The address or username.
 * @param int    $until   Unix time the lockout ends.
 * @param string $reason  The sentence shown in the journal and on screen.
 * @return bool Whether a lockout was written.
 */
function lynbro_login_guard_block_until( $type, $subject, $until, $reason ) {
	$subject = strtolower( trim( (string) $subject ) );
	$until   = (int) $until;
	if ( '' === $subject || $until <= time() ) {
		return false;
	}
	$type    = 'user' === $type ? 'user' : 'ip';
	$expires = gmdate( 'Y-m-d H:i:s', $until );

	global $wpdb;
	$table = lynbro_login_guard_blocks_table();
	// phpcs:disable WordPress.DB.DirectDatabaseQuery -- own table name; every value is prepared.
	$previous = $wpdb->get_row(
		$wpdb->prepare( "SELECT * FROM %i WHERE subject_type = %s AND subject = %s", $table, $type, $subject )
	);
	if ( $previous && strtotime( $previous->expires_at . ' UTC' ) >= $until ) {
		return false;
	}
	$data   = array(
		'subject_type' => $type,
		'subject'      => substr( $subject, 0, 200 ),
		'created_at'   => current_time( 'mysql', true ),
		'expires_at'   => $expires,
		'strikes'      => $previous ? (int) $previous->strikes : 1,
		'reason'       => (string) $reason,
	);
	$format = array( '%s', '%s', '%s', '%s', '%d', '%s' );
	if ( $previous ) {
		$wpdb->update( $table, $data, array( 'id' => (int) $previous->id ), $format, array( '%d' ) );
	} else {
		$wpdb->insert( $table, $data, $format );
	}
	// phpcs:enable
	return true;
}

/**
 * Lift a lockout, and forget the failures that caused it.
 *
 * Clearing the counter matters: lifting a block while the failures that
 * triggered it are still inside the window means the next attempt locks the
 * subject straight back out, which reads to the owner as a broken button.
 *
 * @param string $type    'ip' or 'user'.
 * @param string $subject Address or username.
 * @return bool
 */
function lynbro_login_guard_unblock( $type, $subject ) {
	$subject = strtolower( trim( (string) $subject ) );
	if ( '' === $subject ) {
		return false;
	}
	$type = 'user' === $type ? 'user' : 'ip';

	global $wpdb;
	$deleted = $wpdb->delete( // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- own table.
		lynbro_login_guard_blocks_table(),
		array( 'subject_type' => $type, 'subject' => $subject ),
		array( '%s', '%s' )
	);

	if ( 'ip' === $type ) {
		lynbro_login_guard_clear_failures_for_ip( $subject );
	} else {
		lynbro_login_guard_clear_failures_for_user( $subject );
	}

	lynbro_login_guard_log(
		array(
			'event'       => 'released',
			'outcome'     => 'allowed',
			'ip'          => 'ip' === $type ? $subject : lynbro_login_guard_client_ip(),
			'username'    => 'user' === $type ? $subject : '',
			'reason_code' => 'manual_release',
			'reason'      => __( 'You lifted this block by hand.', 'lynbro-login-guard' ),
		)
	);

	return (bool) $deleted;
}

/**
 * Every lockout that has not yet expired.
 *
 * @return array<int,object>
 */
function lynbro_login_guard_active_blocks() {
	global $wpdb;
	$table = lynbro_login_guard_blocks_table();
	// phpcs:disable WordPress.DB.DirectDatabaseQuery -- own table name; the cut-off is prepared.
	$rows = $wpdb->get_results(
		$wpdb->prepare( "SELECT * FROM %i WHERE expires_at > %s ORDER BY expires_at DESC", $table, current_time( 'mysql', true ) )
	);
	// phpcs:enable
	return is_array( $rows ) ? $rows : array();
}

/**
 * Drop lockouts that have run out. Called from the daily prune.
 *
 * @return int Rows removed.
 */
function lynbro_login_guard_prune_blocks() {
	global $wpdb;
	$table = lynbro_login_guard_blocks_table();
	// A lapsed row is kept for a day so that the escalation counter survives a
	// bot pausing for exactly as long as its last lockout.
	$cutoff = gmdate( 'Y-m-d H:i:s', time() - DAY_IN_SECONDS );
	// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- own table name; the cut-off is prepared.
	return (int) $wpdb->query( $wpdb->prepare( "DELETE FROM %i WHERE expires_at < %s", $table, $cutoff ) );
}
