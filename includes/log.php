<?php
/**
 * The sign-in journal.
 *
 * One row per notable event. It exists so that "why can I not get in?" has a
 * sentence for an answer rather than a shrug, and so that every automatic
 * decision this plugin makes can be undone from the screen that shows it.
 *
 * @package LynbroLoginGuard
 */

defined( 'ABSPATH' ) || exit;

/**
 * Fully-qualified journal table name.
 *
 * @return string
 */
function lynbro_login_guard_log_table() {
	global $wpdb;
	return $wpdb->prefix . 'lynbro_login_guard_log';
}

/**
 * Create or update the journal table.
 *
 * @return void
 */
function lynbro_login_guard_create_log_table() {
	global $wpdb;
	require_once ABSPATH . 'wp-admin/includes/upgrade.php';

	$table   = lynbro_login_guard_log_table();
	$collate = $wpdb->get_charset_collate();

	$sql = "CREATE TABLE {$table} (
		id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
		created_at datetime NOT NULL,
		event varchar(32) NOT NULL DEFAULT '',
		outcome varchar(16) NOT NULL DEFAULT '',
		ip varchar(45) NOT NULL DEFAULT '',
		username varchar(200) NOT NULL DEFAULT '',
		user_id bigint(20) unsigned NOT NULL DEFAULT 0,
		reason_code varchar(40) NOT NULL DEFAULT '',
		reason text NULL,
		detail varchar(255) NOT NULL DEFAULT '',
		user_agent varchar(255) NOT NULL DEFAULT '',
		PRIMARY KEY  (id),
		KEY created_at (created_at),
		KEY ip_created (ip(45), created_at),
		KEY user_created (username(100), created_at),
		KEY event (event)
	) {$collate};";

	dbDelta( $sql );
}

/**
 * The events this plugin records, with the sentence shown for each.
 *
 * @return array<string,string>
 */
function lynbro_login_guard_event_labels() {
	return array(
		'failed'        => __( 'Sign-in failed', 'lynbro-login-guard' ),
		'success'       => __( 'Signed in', 'lynbro-login-guard' ),
		'locked'        => __( 'Locked out', 'lynbro-login-guard' ),
		'blocked'       => __( 'Sign-in refused', 'lynbro-login-guard' ),
		'hidden_hit'    => __( 'Old login address visited', 'lynbro-login-guard' ),
		'twofactor'     => __( 'Two-factor code rejected', 'lynbro-login-guard' ),
		'twofactor_ok'  => __( 'Two-factor code accepted', 'lynbro-login-guard' ),
		'released'      => __( 'Block lifted by you', 'lynbro-login-guard' ),
		'slug_changed'  => __( 'Login address changed', 'lynbro-login-guard' ),
	);
}

/**
 * Record an event.
 *
 * @param array<string,mixed> $entry event, outcome, ip, username, user_id,
 *                                   reason_code, reason, detail.
 * @return int Inserted row id, or 0 when the journal is off or the insert failed.
 */
function lynbro_login_guard_log( $entry ) {
	if ( ! lynbro_login_guard_option( 'log_enabled' ) ) {
		return 0;
	}
	$entry = wp_parse_args(
		$entry,
		array(
			'event'       => '',
			'outcome'     => '',
			'ip'          => lynbro_login_guard_client_ip(),
			'username'    => '',
			'user_id'     => 0,
			'reason_code' => '',
			'reason'      => '',
			'detail'      => '',
		)
	);
	if ( 'success' === $entry['event'] && ! lynbro_login_guard_option( 'log_success' ) ) {
		return 0;
	}

	$agent = isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '';

	global $wpdb;
	$ok = $wpdb->insert( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- own table, no core API for it.
		lynbro_login_guard_log_table(),
		array(
			'created_at'  => current_time( 'mysql', true ),
			'event'       => substr( (string) $entry['event'], 0, 32 ),
			'outcome'     => substr( (string) $entry['outcome'], 0, 16 ),
			'ip'          => lynbro_login_guard_option( 'store_ip' ) ? substr( (string) $entry['ip'], 0, 45 ) : '',
			'username'    => substr( (string) $entry['username'], 0, 200 ),
			'user_id'     => (int) $entry['user_id'],
			'reason_code' => substr( (string) $entry['reason_code'], 0, 40 ),
			'reason'      => (string) $entry['reason'],
			'detail'      => substr( (string) $entry['detail'], 0, 255 ),
			'user_agent'  => substr( $agent, 0, 255 ),
		),
		array( '%s', '%s', '%s', '%s', '%s', '%d', '%s', '%s', '%s', '%s' )
	);

	/**
	 * Fires after an event has been recorded.
	 *
	 * @param array<string,mixed> $entry The event as written.
	 */
	do_action( 'lynbro_login_guard_logged', $entry );

	return $ok ? (int) $wpdb->insert_id : 0;
}

/**
 * How many failures this address produced inside the window.
 *
 * The count is taken from the journal rather than a counter, so that clearing a
 * block from the screen and clearing it from the data are the same act.
 *
 * @param string $ip      Client address.
 * @param int    $minutes Look-back window.
 * @return int
 */
function lynbro_login_guard_count_failures_by_ip( $ip, $minutes ) {
	if ( '' === $ip ) {
		return 0;
	}
	global $wpdb;
	$since = gmdate( 'Y-m-d H:i:s', time() - ( max( 1, (int) $minutes ) * MINUTE_IN_SECONDS ) );
	$table = lynbro_login_guard_log_table();
	// phpcs:disable WordPress.DB.DirectDatabaseQuery -- own table name; every value is prepared.
	return (int) $wpdb->get_var(
		$wpdb->prepare(
			"SELECT COUNT(*) FROM %i WHERE event = 'failed' AND ip = %s AND created_at >= %s",
			$table,
			$ip,
			$since
		)
	);
	// phpcs:enable
}

/**
 * How many failures this username collected inside the window.
 *
 * @param string $username Submitted username.
 * @param int    $minutes  Look-back window.
 * @return int
 */
function lynbro_login_guard_count_failures_by_user( $username, $minutes ) {
	$username = strtolower( trim( (string) $username ) );
	if ( '' === $username ) {
		return 0;
	}
	global $wpdb;
	$since = gmdate( 'Y-m-d H:i:s', time() - ( max( 1, (int) $minutes ) * MINUTE_IN_SECONDS ) );
	$table = lynbro_login_guard_log_table();
	// phpcs:disable WordPress.DB.DirectDatabaseQuery -- own table name; every value is prepared.
	return (int) $wpdb->get_var(
		$wpdb->prepare(
			"SELECT COUNT(*) FROM %i WHERE event = 'failed' AND LOWER(username) = %s AND created_at >= %s",
			$table,
			$username,
			$since
		)
	);
	// phpcs:enable
}

/**
 * A page of journal rows for the admin screen.
 *
 * @param array<string,mixed> $args event, search, paged, per_page.
 * @return array{rows:array<int,object>,total:int}
 */
function lynbro_login_guard_log_query( $args = array() ) {
	global $wpdb;
	$args = wp_parse_args(
		$args,
		array( 'event' => 'stopped', 'search' => '', 'paged' => 1, 'per_page' => 25 )
	);

	// One static query for every view, so the SQL is the same text whatever the
	// filters are: a mode decides which event condition applies, and an empty
	// search switches the search condition off. Every value is a placeholder.
	$event = (string) $args['event'];
	if ( 'stopped' === $event ) {
		// The default view is what the plugin acted on. Everything else is still
		// recorded, but burying five refusals under two hundred quiet rows helps
		// nobody.
		$mode = 'stopped';
	} elseif ( array_key_exists( $event, lynbro_login_guard_event_labels() ) ) {
		$mode = 'one';
	} else {
		$mode = 'all';
	}
	$search = (string) $args['search'];
	$like   = '%' . $wpdb->esc_like( $search ) . '%';

	$table    = lynbro_login_guard_log_table();
	$per_page = max( 1, min( 200, (int) $args['per_page'] ) );
	$offset   = max( 0, ( (int) $args['paged'] - 1 ) * $per_page );

	// phpcs:disable WordPress.DB.DirectDatabaseQuery -- own table; nothing here is cacheable across requests.
	$total = (int) $wpdb->get_var(
		$wpdb->prepare(
			"SELECT COUNT(*) FROM %i WHERE ( %s = 'all' OR ( %s = 'stopped' AND event IN ( 'blocked', 'locked', 'twofactor' ) ) OR ( %s = 'one' AND event = %s ) ) AND ( %s = '' OR username LIKE %s OR ip LIKE %s OR reason LIKE %s OR detail LIKE %s )",
			$table,
			$mode,
			$mode,
			$mode,
			$event,
			$search,
			$like,
			$like,
			$like,
			$like
		)
	);
	$rows = $wpdb->get_results(
		$wpdb->prepare(
			"SELECT * FROM %i WHERE ( %s = 'all' OR ( %s = 'stopped' AND event IN ( 'blocked', 'locked', 'twofactor' ) ) OR ( %s = 'one' AND event = %s ) ) AND ( %s = '' OR username LIKE %s OR ip LIKE %s OR reason LIKE %s OR detail LIKE %s ) ORDER BY created_at DESC, id DESC LIMIT %d OFFSET %d",
			$table,
			$mode,
			$mode,
			$mode,
			$event,
			$search,
			$like,
			$like,
			$like,
			$like,
			$per_page,
			$offset
		)
	);
	// phpcs:enable

	return array( 'rows' => is_array( $rows ) ? $rows : array(), 'total' => $total );
}

/**
 * Counts per event for the overview, over the last N days.
 *
 * @param int $days Look-back window in days.
 * @return array<string,int>
 */
function lynbro_login_guard_log_summary( $days = 7 ) {
	global $wpdb;
	$since = gmdate( 'Y-m-d H:i:s', time() - ( max( 1, (int) $days ) * DAY_IN_SECONDS ) );
	$table = lynbro_login_guard_log_table();
	// phpcs:disable WordPress.DB.DirectDatabaseQuery -- own table name; the cut-off is prepared.
	$rows = $wpdb->get_results(
		$wpdb->prepare( "SELECT event, COUNT(*) AS n FROM %i WHERE created_at >= %s GROUP BY event", $table, $since )
	);
	// phpcs:enable

	$out = array();
	foreach ( (array) $rows as $row ) {
		$out[ (string) $row->event ] = (int) $row->n;
	}
	return $out;
}

/**
 * One journal row by id.
 *
 * @param int $id Row id.
 * @return object|null
 */
function lynbro_login_guard_log_get( $id ) {
	global $wpdb;
	$table = lynbro_login_guard_log_table();
	// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- own table name; the id is prepared.
	return $wpdb->get_row( $wpdb->prepare( "SELECT * FROM %i WHERE id = %d", $table, (int) $id ) );
}

/**
 * Forget the failures recorded against an address, so its count starts again.
 *
 * @param string $ip Client address.
 * @return int Rows removed.
 */
function lynbro_login_guard_clear_failures_for_ip( $ip ) {
	if ( '' === $ip ) {
		return 0;
	}
	global $wpdb;
	$table = lynbro_login_guard_log_table();
	// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- own table name; the address is prepared.
	return (int) $wpdb->query( $wpdb->prepare( "DELETE FROM %i WHERE event = 'failed' AND ip = %s", $table, $ip ) );
}

/**
 * Forget the failures recorded against a username.
 *
 * @param string $username Submitted username.
 * @return int Rows removed.
 */
function lynbro_login_guard_clear_failures_for_user( $username ) {
	$username = strtolower( trim( (string) $username ) );
	if ( '' === $username ) {
		return 0;
	}
	global $wpdb;
	$table = lynbro_login_guard_log_table();
	// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- own table name; the name is prepared.
	return (int) $wpdb->query( $wpdb->prepare( "DELETE FROM %i WHERE event = 'failed' AND LOWER(username) = %s", $table, $username ) );
}

/**
 * Empty the journal.
 *
 * @return void
 */
function lynbro_login_guard_log_truncate() {
	global $wpdb;
	$table = lynbro_login_guard_log_table();
	// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- own table name, no user input.
	$wpdb->query( $wpdb->prepare( "DELETE FROM %i", $table ) );
}

/**
 * Drop rows past the retention window. Runs daily.
 *
 * @return int Rows removed.
 */
function lynbro_login_guard_prune_log() {
	global $wpdb;
	$days  = max( 1, (int) lynbro_login_guard_option( 'log_retention_days' ) );
	$since = gmdate( 'Y-m-d H:i:s', time() - ( $days * DAY_IN_SECONDS ) );
	$table = lynbro_login_guard_log_table();
	// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- own table name; the cut-off is prepared.
	$removed = (int) $wpdb->query( $wpdb->prepare( "DELETE FROM %i WHERE created_at < %s", $table, $since ) );

	lynbro_login_guard_prune_blocks();

	return $removed;
}

/**
 * Export the journal as CSV. The data is the site owner's; they can take it.
 *
 * @param int $limit Maximum rows.
 * @return string CSV text, header row first.
 */
function lynbro_login_guard_log_csv( $limit = 5000 ) {
	global $wpdb;
	$table = lynbro_login_guard_log_table();
	$limit = max( 1, (int) $limit );
	// phpcs:disable WordPress.DB.DirectDatabaseQuery -- own table name; the limit is prepared.
	$rows = $wpdb->get_results(
		$wpdb->prepare( "SELECT * FROM %i ORDER BY created_at DESC, id DESC LIMIT %d", $table, $limit ),
		ARRAY_A
	);
	// phpcs:enable

	$columns = array( 'created_at', 'event', 'outcome', 'ip', 'username', 'user_id', 'reason_code', 'reason', 'detail', 'user_agent' );
	$out     = array( implode( ',', $columns ) );
	foreach ( (array) $rows as $row ) {
		$cells = array();
		foreach ( $columns as $column ) {
			$value = isset( $row[ $column ] ) ? (string) $row[ $column ] : '';
			// A leading =, +, - or @ turns a cell into a formula in a spreadsheet.
			if ( '' !== $value && false !== strpos( "=+-@\t\r", $value[0] ) ) {
				$value = "'" . $value;
			}
			$cells[] = '"' . str_replace( '"', '""', $value ) . '"';
		}
		$out[] = implode( ',', $cells );
	}
	return implode( "\n", $out ) . "\n";
}
