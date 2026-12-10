<?php
/**
 * The arithmetic behind a lockout, kept apart from where lockouts are stored.
 *
 * These two are pure: give them numbers and they give you numbers, with no
 * database in the way. That is deliberate. "Every lockout ends" is a promise
 * this plugin makes on its settings screen and in its readme, and a promise
 * like that deserves a test rather than a comment — which it gets, in
 * tests/test-engine.php.
 *
 * @package LynbroLoginGuard
 */

defined( 'ABSPATH' ) || exit;

/**
 * How long the next lockout for this subject lasts.
 *
 * Kept as its own function with no storage in it so the arithmetic can be
 * checked directly: the ceiling is the promise that every lockout ends, and a
 * promise like that wants a test rather than a comment.
 *
 * @param int  $strikes  How many lockouts this subject has had, this one included.
 * @param int  $base     The owner's chosen wait, in minutes.
 * @param int  $ceiling  The longest wait the owner allows, in minutes.
 * @param bool $escalate Whether repeat offenders wait longer.
 * @return int Minutes.
 */
function lynbro_login_guard_lockout_length( $strikes, $base, $ceiling, $escalate ) {
	$base    = max( 1, (int) $base );
	$ceiling = max( $base, (int) $ceiling );
	if ( ! $escalate ) {
		return $base;
	}
	$doublings = min( 12, max( 0, (int) $strikes - 1 ) );
	return (int) min( $ceiling, $base * ( 2 ** $doublings ) );
}

/**
 * How long is left on a lockout, in whole minutes, at least one.
 *
 * @param object $block Lockout row.
 * @return int
 */
function lynbro_login_guard_block_minutes_left( $block ) {
	$left = strtotime( (string) $block->expires_at . ' UTC' ) - time();
	return max( 1, (int) ceil( $left / MINUTE_IN_SECONDS ) );
}
