<?php
/**
 * Two-factor set-up, on the profile screen where people expect to find it.
 *
 * The whole exchange happens on this page: a QR code drawn here, a secret shown
 * here, and a code typed back to prove the app and the server agree before
 * anything is switched on. Turning it on without that proof is how people end
 * up with a working setting and a phone that cannot open it.
 *
 * @package LynbroLoginGuard
 */

defined( 'ABSPATH' ) || exit;

/**
 * Add our section to a profile screen.
 *
 * @param WP_User $user The account being edited.
 * @return void
 */
function lynbro_login_guard_profile_section( $user ) {
	if ( ! lynbro_login_guard_option( 'twofactor' ) ) {
		return;
	}
	if ( ! ( get_current_user_id() === $user->ID || current_user_can( 'edit_user', $user->ID ) ) ) {
		return;
	}

	$own    = get_current_user_id() === (int) $user->ID;
	$active = lynbro_login_guard_2fa_active( $user->ID );
	?>
	<h2 id="lynbro-login-guard-2fa"><?php esc_html_e( 'Two-factor sign-in', 'lynbro-login-guard' ); ?></h2>
	<div class="lynbro-lg-profile">
		<?php
		if ( lynbro_login_guard_disabled() ) {
			echo '<p class="description">' . esc_html__( 'Two-factor sign-in is switched off for the whole site by a line in wp-config.php.', 'lynbro-login-guard' ) . '</p>';
			echo '</div>';
			return;
		}
		if ( $active ) {
			lynbro_login_guard_render_2fa_active( $user, $own );
		} elseif ( $own ) {
			lynbro_login_guard_render_2fa_setup( $user );
		} else {
			echo '<p class="description">' . esc_html__( 'This account has not set up two-factor sign-in. Only the account holder can set it up, because only they can hold the second factor.', 'lynbro-login-guard' ) . '</p>';
		}

		if ( lynbro_login_guard_2fa_required_for( $user ) && ! $active ) {
			echo '<p class="description"><strong>' . esc_html__( 'This account&#8217;s role is one you have said must use two-factor sign-in.', 'lynbro-login-guard' ) . '</strong></p>';
		}
		?>
	</div>
	<?php
}
add_action( 'show_user_profile', 'lynbro_login_guard_profile_section' );
add_action( 'edit_user_profile', 'lynbro_login_guard_profile_section' );

/**
 * The panel shown when two-factor is already on.
 *
 * @param WP_User $user The account.
 * @param bool    $own  Whether this is the current user's own profile.
 * @return void
 */
function lynbro_login_guard_render_2fa_active( $user, $own ) {
	$left = lynbro_login_guard_backup_codes_left( $user->ID );
	?>
	<p><strong><?php esc_html_e( 'On.', 'lynbro-login-guard' ); ?></strong>
		<?php esc_html_e( 'Signing in asks for a code from the authenticator app after the password.', 'lynbro-login-guard' ); ?>
	</p>
	<p class="description">
		<?php
		printf(
			/* translators: %d: number of unused recovery codes. */
			esc_html( _n( '%d recovery code left.', '%d recovery codes left.', $left, 'lynbro-login-guard' ) ),
			(int) $left
		);
		echo ' ';
		esc_html_e( 'Each one works once, for the day the phone is not to hand.', 'lynbro-login-guard' );
		?>
	</p>
	<p class="lynbro-tools-row">
		<?php if ( $own ) : ?>
			<button type="submit" name="lynbro_lg_profile_action" value="new_codes" class="button">
				<?php esc_html_e( 'Make a new set of recovery codes', 'lynbro-login-guard' ); ?>
			</button>
		<?php endif; ?>
		<?php if ( ! lynbro_login_guard_2fa_locked_on( $user ) ) : ?>
		<button type="submit" name="lynbro_lg_profile_action" value="disable" class="button button-link-delete"
			onclick="return confirm('<?php echo esc_js( __( 'Switch two-factor sign-in off for this account?', 'lynbro-login-guard' ) ); ?>');">
			<?php
			echo esc_html(
				$own
					? __( 'Switch it off for my account', 'lynbro-login-guard' )
					: __( 'Switch it off for this account', 'lynbro-login-guard' )
			);
			?>
		</button>
		<?php endif; ?>
	</p>
	<?php if ( lynbro_login_guard_2fa_locked_on( $user ) ) : ?>
		<p class="description">
			<?php esc_html_e( 'Your role has to use two-factor sign-in, so it stays on. Lost the phone? Sign in with a recovery code and set it up again, or ask another administrator to switch it off for you.', 'lynbro-login-guard' ); ?>
		</p>
	<?php endif; ?>
	<?php if ( ! $own ) : ?>
		<p class="description">
			<?php esc_html_e( 'Switching it off from here is the way back for somebody who has lost both their phone and their recovery codes. It is written to the Login Guard journal with your name on it.', 'lynbro-login-guard' ); ?>
		</p>
	<?php endif; ?>
	<?php
	lynbro_login_guard_show_pending_codes();
}

/**
 * The panel shown when two-factor is not yet on: QR code, secret and proof.
 *
 * @param WP_User $user The account.
 * @return void
 */
function lynbro_login_guard_render_2fa_setup( $user ) {
	// The secret is made now and kept against the account, but two-factor is not
	// switched on until a code proves the app has it. A half-finished set-up
	// therefore costs nothing and blocks nothing.
	$secret = (string) get_user_meta( $user->ID, LYNBRO_LOGIN_GUARD_META_SECRET, true );
	if ( '' === $secret ) {
		$secret = lynbro_login_guard_totp_new_secret();
		update_user_meta( $user->ID, LYNBRO_LOGIN_GUARD_META_SECRET, $secret );
	}

	$issuer = wp_specialchars_decode( (string) get_option( 'blogname' ), ENT_QUOTES );
	$uri    = lynbro_login_guard_totp_uri( $secret, $user->user_login, $issuer );
	$svg    = lynbro_login_guard_qr_svg( $uri, 4, __( 'QR code for your authenticator app', 'lynbro-login-guard' ) );
	?>
	<p class="description">
		<?php esc_html_e( 'Scan this with an authenticator app — any of them will do — then type the six digits it shows, to prove your phone and this site agree. Nothing is switched on until they do.', 'lynbro-login-guard' ); ?>
	</p>
	<div class="lynbro-lg-enrol">
		<div class="lynbro-lg-qr">
			<?php
			if ( '' !== $svg ) {
				echo wp_kses( $svg, lynbro_login_guard_svg_tags() );
			} else {
				echo '<p class="description">' . esc_html__( 'The QR code could not be drawn. Type the key below into the app by hand instead — it works exactly the same.', 'lynbro-login-guard' ) . '</p>';
			}
			?>
		</div>
		<div class="lynbro-lg-secret">
			<p><strong><?php esc_html_e( 'Or type this key in by hand', 'lynbro-login-guard' ); ?></strong></p>
			<p><code><?php echo esc_html( lynbro_login_guard_totp_readable( $secret ) ); ?></code></p>
			<p class="description">
				<?php esc_html_e( 'The QR code is drawn on your own server. The key is not sent anywhere to make it — that is the one value that must never leave this site.', 'lynbro-login-guard' ); ?>
			</p>
			<p>
				<label for="lynbro_lg_confirm"><strong><?php esc_html_e( 'Code from the app', 'lynbro-login-guard' ); ?></strong></label><br />
				<input type="text" id="lynbro_lg_confirm" name="lynbro_lg_confirm" class="regular-text"
					inputmode="numeric" autocomplete="one-time-code" value="" />
			</p>
			<p>
				<button type="submit" name="lynbro_lg_profile_action" value="enable" class="button button-primary">
					<?php esc_html_e( 'Switch on two-factor sign-in', 'lynbro-login-guard' ); ?>
				</button>
			</p>
		</div>
	</div>
	<?php
}

/**
 * The tags wp_kses is allowed to keep in our inline SVG.
 *
 * @return array<string,array<string,bool>>
 */
function lynbro_login_guard_svg_tags() {
	return array(
		'svg'  => array(
			'xmlns' => true,
			'width' => true,
			'height' => true,
			'viewbox' => true,
			'role' => true,
			'aria-label' => true,
		),
		'rect' => array( 'width' => true, 'height' => true, 'fill' => true ),
		'path' => array( 'd' => true, 'fill' => true ),
	);
}

/**
 * Show recovery codes exactly once, right after they are made.
 *
 * They are kept in a transient rather than in the account, because only the
 * hashes are stored: once this page is closed nobody can produce them again,
 * including us.
 *
 * @return void
 */
function lynbro_login_guard_show_pending_codes() {
	$key   = 'lynbro_lg_codes_' . get_current_user_id();
	$codes = get_transient( $key );
	if ( ! is_array( $codes ) || ! $codes ) {
		return;
	}
	delete_transient( $key );
	?>
	<div class="lynbro-lg-codes">
		<p><strong><?php esc_html_e( 'Your recovery codes. Write them down now — this is the only time they are shown.', 'lynbro-login-guard' ); ?></strong></p>
		<ul>
			<?php foreach ( $codes as $code ) : ?>
				<li><code><?php echo esc_html( (string) $code ); ?></code></li>
			<?php endforeach; ?>
		</ul>
		<p class="description">
			<?php esc_html_e( 'Each one signs you in once, instead of a code from the app. Only their hashes are kept here, so nobody can read them back — not you, not us.', 'lynbro-login-guard' ); ?>
		</p>
	</div>
	<?php
}

/**
 * Handle the profile buttons.
 *
 * @param int $user_id The account being saved.
 * @return void
 */
function lynbro_login_guard_save_profile( $user_id ) {
	// phpcs:ignore WordPress.Security.NonceVerification.Missing -- core verifies the profile nonce before personal_options_update / edit_user_profile_update fire; the capability is checked below as well.
	$action = isset( $_POST['lynbro_lg_profile_action'] ) ? sanitize_key( wp_unslash( $_POST['lynbro_lg_profile_action'] ) ) : '';
	if ( '' === $action ) {
		return;
	}
	if ( ! current_user_can( 'edit_user', (int) $user_id ) ) {
		return;
	}
	$user = get_user_by( 'id', (int) $user_id );
	if ( ! $user ) {
		return;
	}

	switch ( $action ) {
		case 'enable':
			// Only the account holder can switch it on: somebody else pressing this
			// would be switching on a second factor they hold and the owner does not.
			if ( get_current_user_id() !== (int) $user_id ) {
				return;
			}
			// phpcs:ignore WordPress.Security.NonceVerification.Missing -- see above.
			$code   = isset( $_POST['lynbro_lg_confirm'] ) ? sanitize_text_field( wp_unslash( $_POST['lynbro_lg_confirm'] ) ) : '';
			$secret = (string) get_user_meta( $user_id, LYNBRO_LOGIN_GUARD_META_SECRET, true );
			$step   = lynbro_login_guard_totp_verify( $secret, $code, (int) lynbro_login_guard_option( 'twofactor_window' ) );
			if ( ! $step ) {
				return; // Nothing is switched on; the page comes back with the same QR code.
			}
			update_user_meta( $user_id, LYNBRO_LOGIN_GUARD_META_ENABLED, 1 );
			update_user_meta( $user_id, LYNBRO_LOGIN_GUARD_META_LAST_STEP, $step );
			set_transient( 'lynbro_lg_codes_' . $user_id, lynbro_login_guard_new_backup_codes( $user_id ), 5 * MINUTE_IN_SECONDS );

			lynbro_login_guard_log(
				array(
					'event'       => 'released',
					'outcome'     => 'changed',
					'username'    => $user->user_login,
					'user_id'     => (int) $user_id,
					'reason_code' => 'twofactor_on',
					'reason'      => __( 'Two-factor sign-in was switched on for this account, after a code from the app matched.', 'lynbro-login-guard' ),
				)
			);
			break;

		case 'new_codes':
			if ( get_current_user_id() !== (int) $user_id ) {
				return;
			}
			set_transient( 'lynbro_lg_codes_' . $user_id, lynbro_login_guard_new_backup_codes( $user_id ), 5 * MINUTE_IN_SECONDS );
			break;

		case 'disable':
			// A required second factor is not the account holder's to drop; another
			// administrator resetting it (the lost-phone path) is still allowed.
			if ( lynbro_login_guard_2fa_locked_on( $user ) ) {
				return;
			}
			lynbro_login_guard_disable_2fa( (int) $user_id, get_current_user_id() );
			break;
	}
}
add_action( 'personal_options_update', 'lynbro_login_guard_save_profile' );
add_action( 'edit_user_profile_update', 'lynbro_login_guard_save_profile' );
