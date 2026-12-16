<?php
/**
 * The overview screen.
 *
 * Two questions get answered above the fold, because they are the two people
 * actually have: "what is my sign-in address" and "how do I get back in if
 * this goes wrong". Everything else is below them.
 *
 * @package LynbroLoginGuard
 */

defined( 'ABSPATH' ) || exit;

/**
 * Render the overview.
 *
 * @return void
 */
function lynbro_login_guard_render_dashboard() {
	if ( ! current_user_can( 'manage_options' ) ) {
		wp_die( esc_html__( 'You do not have permission to view this page.', 'lynbro-login-guard' ) );
	}

	lynbro_login_guard_handle_dashboard_actions();

	$facts   = lynbro_login_guard_recovery_facts();
	$summary = lynbro_login_guard_log_summary( 7 );
	$blocks  = lynbro_login_guard_active_blocks();
	$labels  = lynbro_login_guard_event_labels();
	?>
	<div class="wrap lynbro-wrap lynbro-lg">
		<h1><?php esc_html_e( 'Login Guard', 'lynbro-login-guard' ); ?></h1>
		<?php
		lynbro_login_guard_tabs( 'lynbro-login-guard' );
		settings_errors( LYNBRO_LOGIN_GUARD_OPTION );
		lynbro_login_guard_print_status();
		?>

		<?php lynbro_login_guard_render_wps_offer(); ?>
		<?php lynbro_login_guard_render_lla_offer(); ?>

		<div class="lynbro-section lynbro-lg-address">
			<h2><?php esc_html_e( 'Your sign-in address', 'lynbro-login-guard' ); ?></h2>
			<p class="lynbro-lg-url"><code><?php echo esc_html( $facts['login_url'] ); ?></code></p>
			<p class="desc">
				<?php esc_html_e( 'Bookmark it. This is the only address that shows the sign-in form.', 'lynbro-login-guard' ); ?>
			</p>
		</div>

		<div class="lynbro-section lynbro-lg-escape">
			<h2><?php esc_html_e( 'If you ever cannot get in', 'lynbro-login-guard' ); ?></h2>
			<p class="desc">
				<?php esc_html_e( 'Add this one line to wp-config.php. Every guard in this plugin switches off, the sign-in page goes back to where WordPress put it, and not one setting is lost. Take the line out again when you are back in.', 'lynbro-login-guard' ); ?>
			</p>
			<p><code class="lynbro-lg-hatch"><?php echo esc_html( $facts['escape_hatch'] ); ?></code></p>
			<p class="lynbro-muted">
				<?php
				printf(
					/* translators: %s: absolute path to wp-config.php. */
					esc_html__( 'On this install that file is at %s.', 'lynbro-login-guard' ),
					'<code>' . esc_html( $facts['wp_config_path'] ) . '</code>'
				);
				?>
			</p>
			<p class="lynbro-muted">
				<?php esc_html_e( 'With WP-CLI: wp lynbro-login-guard url prints the address, and wp lynbro-login-guard off puts the page back.', 'lynbro-login-guard' ); ?>
			</p>
			<?php if ( $facts['email_on_change'] && '' !== $facts['admin_email'] ) : ?>
				<p class="lynbro-muted">
					<?php
					printf(
						/* translators: %s: the site's administration e-mail address. */
						esc_html__( 'Whenever the address changes, it is also e-mailed to %s from your own site.', 'lynbro-login-guard' ),
						esc_html( $facts['admin_email'] )
					);
					?>
				</p>
			<?php endif; ?>
		</div>

		<div class="lynbro-section">
			<h2><?php esc_html_e( 'The last seven days', 'lynbro-login-guard' ); ?></h2>
			<?php if ( ! array_sum( $summary ) ) : ?>
				<p class="desc"><?php esc_html_e( 'Nothing to report yet. Once anything is refused or held out, it shows up here and in the journal, with the reason.', 'lynbro-login-guard' ); ?></p>
			<?php else : ?>
				<div class="lynbro-grid lynbro-lg-counts">
					<?php foreach ( $summary as $event => $count ) : ?>
						<div class="lynbro-card">
							<h3><?php echo esc_html( number_format_i18n( $count ) ); ?></h3>
							<p><?php echo esc_html( isset( $labels[ $event ] ) ? $labels[ $event ] : $event ); ?></p>
						</div>
					<?php endforeach; ?>
				</div>
				<p>
					<a class="button" href="<?php echo esc_url( admin_url( 'admin.php?page=lynbro-login-guard-log' ) ); ?>">
						<?php esc_html_e( 'Open the journal', 'lynbro-login-guard' ); ?>
					</a>
				</p>
			<?php endif; ?>
		</div>

		<div class="lynbro-section">
			<h2><?php esc_html_e( 'Currently held out', 'lynbro-login-guard' ); ?></h2>
			<?php if ( ! $blocks ) : ?>
				<p class="desc"><?php esc_html_e( 'Nobody. Every lockout ends on its own; this list is only what has not run out yet.', 'lynbro-login-guard' ); ?></p>
			<?php else : ?>
				<table class="widefat striped">
					<thead>
						<tr>
							<th><?php esc_html_e( 'Address or username', 'lynbro-login-guard' ); ?></th>
							<th><?php esc_html_e( 'Why', 'lynbro-login-guard' ); ?></th>
							<th><?php esc_html_e( 'Ends in', 'lynbro-login-guard' ); ?></th>
							<th></th>
						</tr>
					</thead>
					<tbody>
						<?php foreach ( $blocks as $block ) : ?>
							<?php $minutes = lynbro_login_guard_block_minutes_left( $block ); ?>
							<tr>
								<td>
									<code><?php echo esc_html( $block->subject ); ?></code><br />
									<span class="lynbro-muted"><?php
										echo esc_html(
											'user' === $block->subject_type
												? __( 'username', 'lynbro-login-guard' )
												: __( 'address', 'lynbro-login-guard' )
										);
									?></span>
								</td>
								<td><?php echo esc_html( (string) $block->reason ); ?></td>
								<td><?php
									/* translators: %d: number of minutes. */
									printf( esc_html( _n( '%d minute', '%d minutes', $minutes, 'lynbro-login-guard' ) ), (int) $minutes );
								?></td>
								<td>
									<form method="post">
										<?php wp_nonce_field( 'lynbro_login_guard_unblock' ); ?>
										<input type="hidden" name="lynbro_lg_action" value="unblock" />
										<input type="hidden" name="subject_type" value="<?php echo esc_attr( (string) $block->subject_type ); ?>" />
										<input type="hidden" name="subject" value="<?php echo esc_attr( (string) $block->subject ); ?>" />
										<button type="submit" class="button"><?php esc_html_e( 'Let them back in', 'lynbro-login-guard' ); ?></button>
									</form>
								</td>
							</tr>
						<?php endforeach; ?>
					</tbody>
				</table>
			<?php endif; ?>
		</div>

		<?php lynbro_login_guard_render_two_factor_summary(); ?>

		<?php
		if ( function_exists( 'lynbro_render_tools_section' ) ) {
			lynbro_render_tools_section( array( LYNBRO_LOGIN_GUARD_OPTION ), 'lynbro-login-guard' );
		}
		?>
	</div>
	<?php
}

/**
 * Who on this site has two-factor set up, and who is supposed to.
 *
 * @return void
 */
function lynbro_login_guard_render_two_factor_summary() {
	if ( ! lynbro_login_guard_option( 'twofactor' ) ) {
		return;
	}
	$required = lynbro_login_guard_2fa_required_roles();
	$users    = get_users(
		array(
			'meta_key'   => LYNBRO_LOGIN_GUARD_META_ENABLED, // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key -- an indexed meta lookup on an administrator screen, run once per page view.
			'meta_value' => '1',                              // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_value -- same.
			'number'     => 100,
			'fields'     => array( 'ID', 'user_login' ),
		)
	);
	?>
	<div class="lynbro-section">
		<h2><?php esc_html_e( 'Two-factor sign-in', 'lynbro-login-guard' ); ?></h2>
		<?php if ( $required ) : ?>
			<p class="desc">
				<?php
				printf(
					/* translators: %s: comma-separated list of role names. */
					esc_html__( 'Required for: %s. Accounts in those roles are taken to their profile to set it up, not refused — refusing would lock out everybody the moment you switched it on.', 'lynbro-login-guard' ),
					esc_html( implode( ', ', $required ) )
				);
				?>
			</p>
		<?php else : ?>
			<p class="desc"><?php esc_html_e( 'Offered to everybody, required of nobody. Each person turns it on from their own profile.', 'lynbro-login-guard' ); ?></p>
		<?php endif; ?>

		<?php if ( ! $users ) : ?>
			<p class="lynbro-muted"><?php esc_html_e( 'Nobody has set it up yet.', 'lynbro-login-guard' ); ?></p>
		<?php else : ?>
			<p>
				<?php
				$names = array();
				foreach ( $users as $user ) {
					$names[] = $user->user_login;
				}
				printf(
					/* translators: %s: comma-separated list of usernames. */
					esc_html__( 'Set up by: %s', 'lynbro-login-guard' ),
					esc_html( implode( ', ', $names ) )
				);
				?>
			</p>
		<?php endif; ?>
		<p>
			<a class="button" href="<?php echo esc_url( admin_url( 'profile.php#lynbro-login-guard-2fa' ) ); ?>">
				<?php esc_html_e( 'Set up your own', 'lynbro-login-guard' ); ?>
			</a>
		</p>
	</div>
	<?php
}

/**
 * Handle the buttons on this screen.
 *
 * @return void
 */
function lynbro_login_guard_handle_dashboard_actions() {
	// phpcs:ignore WordPress.Security.NonceVerification.Missing -- the nonce for this exact action is checked immediately below.
	$action = isset( $_POST['lynbro_lg_action'] ) ? sanitize_key( wp_unslash( $_POST['lynbro_lg_action'] ) ) : '';
	if ( 'import_wps' === $action ) {
		lynbro_login_guard_handle_wps_import();
		return;
	}
	if ( 'import_lla' === $action || 'dismiss_lla' === $action ) {
		lynbro_login_guard_handle_lla_import( $action );
		return;
	}
	if ( 'unblock' !== $action ) {
		return;
	}
	check_admin_referer( 'lynbro_login_guard_unblock' );
	if ( ! current_user_can( 'manage_options' ) ) {
		wp_die( esc_html__( 'You do not have permission to do that.', 'lynbro-login-guard' ) );
	}

	$type    = isset( $_POST['subject_type'] ) ? sanitize_key( wp_unslash( $_POST['subject_type'] ) ) : 'ip';
	$subject = isset( $_POST['subject'] ) ? sanitize_text_field( wp_unslash( $_POST['subject'] ) ) : '';

	if ( lynbro_login_guard_unblock( $type, $subject ) ) {
		add_settings_error(
			LYNBRO_LOGIN_GUARD_OPTION,
			'lynbro_login_guard_unblocked',
			sprintf(
				/* translators: %s: the address or username that was let back in. */
				__( '%s can sign in again, and the failures that caused the block have been forgotten.', 'lynbro-login-guard' ),
				$subject
			),
			'success'
		);
	}
}

/**
 * Offer to take over the address WPS Hide Login is using.
 *
 * @return void
 */
function lynbro_login_guard_render_wps_offer() {
	if ( ! lynbro_login_guard_wps_offer() ) {
		return;
	}
	$wps = lynbro_login_guard_wps_settings();
	?>
	<div class="lynbro-section lynbro-lg-import">
		<h2><?php esc_html_e( 'Moving over from WPS Hide Login', 'lynbro-login-guard' ); ?></h2>
		<p class="desc">
			<?php
			printf(
				/* translators: %s: the sign-in address WPS Hide Login uses. */
				esc_html__( 'WPS Hide Login keeps your sign-in page at %s. Use the same address here, and nobody who signs in will notice the change. Nothing of WPS Hide Login is changed; deactivate it afterwards.', 'lynbro-login-guard' ),
				'<code>' . esc_html( home_url( '/' . $wps['slug'] . '/' ) ) . '</code>'
			);
			?>
		</p>
		<form method="post">
			<?php wp_nonce_field( 'lynbro_login_guard_import_wps' ); ?>
			<input type="hidden" name="lynbro_lg_action" value="import_wps" />
			<?php submit_button( __( 'Use this address', 'lynbro-login-guard' ), 'primary', 'submit', false ); ?>
		</form>
	</div>
	<?php
}

/**
 * The "Use this address" button.
 *
 * @return void
 */
function lynbro_login_guard_handle_wps_import() {
	check_admin_referer( 'lynbro_login_guard_import_wps' );
	if ( ! current_user_can( 'manage_options' ) ) {
		wp_die( esc_html__( 'You do not have permission to do that.', 'lynbro-login-guard' ) );
	}
	$problem = lynbro_login_guard_import_wps();
	if ( '' !== $problem ) {
		add_settings_error( LYNBRO_LOGIN_GUARD_OPTION, 'lynbro_login_guard_wps', $problem, 'error' );
		return;
	}
	add_settings_error(
		LYNBRO_LOGIN_GUARD_OPTION,
		'lynbro_login_guard_wps',
		sprintf(
			/* translators: %s: the sign-in address now in use. */
			__( 'Done: the sign-in page answers at %s, as before. Now deactivate WPS Hide Login under Plugins.', 'lynbro-login-guard' ),
			lynbro_login_guard_login_url()
		),
		'success'
	);
}

/**
 * Offer to copy what Limit Login Attempts has stored, showing exactly what.
 *
 * @return void
 */
function lynbro_login_guard_render_lla_offer() {
	if ( ! lynbro_login_guard_lla_offer() ) {
		return;
	}
	$plan  = lynbro_login_guard_lla_plan();
	$lines = lynbro_login_guard_lla_plan_lines( $plan );
	$name  = lynbro_login_guard_lla_active();
	?>
	<div class="lynbro-section lynbro-lg-import">
		<h2><?php esc_html_e( 'Moving over from Limit Login Attempts', 'lynbro-login-guard' ); ?></h2>
		<p class="desc">
			<?php
			printf(
				/* translators: %s: plugin name, "Limit Login Attempts" or "Limit Login Attempts Reloaded". */
				esc_html__( '%s has settings stored on this site. Copy them here in one click; nothing of it is changed, and you deactivate it afterwards.', 'lynbro-login-guard' ),
				esc_html( '' !== $name ? $name : 'Limit Login Attempts' )
			);
			?>
		</p>
		<?php if ( $lines ) : ?>
			<ul class="lynbro-lg-import-plan">
				<?php foreach ( $lines as $line ) : ?>
					<li><?php echo esc_html( $line ); ?></li>
				<?php endforeach; ?>
			</ul>
		<?php endif; ?>
		<?php foreach ( $plan['notes'] as $note ) : ?>
			<p class="desc"><?php echo esc_html( $note ); ?></p>
		<?php endforeach; ?>
		<form method="post">
			<?php wp_nonce_field( 'lynbro_login_guard_import_lla' ); ?>
			<button type="submit" class="button button-primary" name="lynbro_lg_action" value="import_lla"><?php esc_html_e( 'Copy these settings', 'lynbro-login-guard' ); ?></button>
			<button type="submit" class="button-link" name="lynbro_lg_action" value="dismiss_lla"><?php esc_html_e( 'Do not offer this again', 'lynbro-login-guard' ); ?></button>
		</form>
	</div>
	<?php
}

/**
 * The "Copy these settings" and "Do not offer this again" buttons.
 *
 * @param string $action import_lla or dismiss_lla.
 * @return void
 */
function lynbro_login_guard_handle_lla_import( $action ) {
	check_admin_referer( 'lynbro_login_guard_import_lla' );
	if ( ! current_user_can( 'manage_options' ) ) {
		wp_die( esc_html__( 'You do not have permission to do that.', 'lynbro-login-guard' ) );
	}
	if ( 'dismiss_lla' === $action ) {
		lynbro_login_guard_dismiss_lla();
		return;
	}
	$result = lynbro_login_guard_import_lla();
	if ( '' !== $result['error'] ) {
		add_settings_error( LYNBRO_LOGIN_GUARD_OPTION, 'lynbro_login_guard_lla', $result['error'], 'error' );
		return;
	}
	$message = __( 'Copied from Limit Login Attempts.', 'lynbro-login-guard' ) . ' ' . implode( ' ', $result['lines'] );
	if ( '' !== lynbro_login_guard_lla_active() ) {
		$message .= ' ' . __( 'Now deactivate Limit Login Attempts under Plugins: while both run, every failed sign-in is counted twice.', 'lynbro-login-guard' );
	}
	add_settings_error( LYNBRO_LOGIN_GUARD_OPTION, 'lynbro_login_guard_lla', $message, 'success' );
}
