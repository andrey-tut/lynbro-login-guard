<?php
/**
 * A QR encoder, in PHP, with no dependencies and no network.
 *
 * Every other plugin that sets up an authenticator app has to get the shared
 * secret into a QR code somehow, and the easy way is to hand the secret to a
 * chart service and show the picture it sends back. That means posting the one
 * value that must never leave the server to somebody else's server, over the
 * open internet, in a URL that ends up in their logs. It is not acceptable
 * here, and neither is bundling a library to avoid writing three hundred lines.
 *
 * So: byte mode, error-correction level M, versions 1 to 20, rendered as inline
 * SVG. That covers an otpauth:// address for any site name a person is likely
 * to have. The output is checked against an independent encoder in
 * tests/test-qr.php — this is exactly the kind of code that is either right or
 * silently wrong, so it is not trusted without a second opinion.
 *
 * Reference: ISO/IEC 18004.
 *
 * @package LynbroLoginGuard
 */

defined( 'ABSPATH' ) || exit;

/**
 * Error-correction level M block structure, by version.
 *
 * Each row: total codewords, EC codewords per block, blocks in group 1, data
 * codewords per group-1 block, blocks in group 2, data codewords per group-2 block.
 *
 * @return array<int,array<int,int>>
 */
function lynbro_login_guard_qr_ec_table() {
	return array(
		1  => array( 26, 10, 1, 16, 0, 0 ),
		2  => array( 44, 16, 1, 28, 0, 0 ),
		3  => array( 70, 26, 1, 44, 0, 0 ),
		4  => array( 100, 18, 2, 32, 0, 0 ),
		5  => array( 134, 24, 2, 43, 0, 0 ),
		6  => array( 172, 16, 4, 27, 0, 0 ),
		7  => array( 196, 18, 4, 31, 0, 0 ),
		8  => array( 242, 22, 2, 38, 2, 39 ),
		9  => array( 292, 22, 3, 36, 2, 37 ),
		10 => array( 346, 26, 4, 43, 1, 44 ),
		11 => array( 404, 30, 1, 50, 4, 51 ),
		12 => array( 466, 22, 6, 36, 2, 37 ),
		13 => array( 532, 22, 8, 37, 1, 38 ),
		14 => array( 581, 24, 4, 40, 5, 41 ),
		15 => array( 655, 24, 5, 41, 5, 42 ),
		16 => array( 733, 28, 7, 45, 3, 46 ),
		17 => array( 815, 28, 10, 46, 1, 47 ),
		18 => array( 901, 26, 9, 43, 4, 44 ),
		19 => array( 991, 26, 3, 44, 11, 45 ),
		20 => array( 1085, 26, 3, 41, 13, 42 ),
	);
}

/**
 * Centres of the alignment patterns, by version.
 *
 * @return array<int,array<int,int>>
 */
function lynbro_login_guard_qr_alignment_table() {
	return array(
		1  => array(),
		2  => array( 6, 18 ),
		3  => array( 6, 22 ),
		4  => array( 6, 26 ),
		5  => array( 6, 30 ),
		6  => array( 6, 34 ),
		7  => array( 6, 22, 38 ),
		8  => array( 6, 24, 42 ),
		9  => array( 6, 26, 46 ),
		10 => array( 6, 28, 50 ),
		11 => array( 6, 30, 54 ),
		12 => array( 6, 32, 58 ),
		13 => array( 6, 34, 62 ),
		14 => array( 6, 26, 46, 66 ),
		15 => array( 6, 26, 48, 70 ),
		16 => array( 6, 26, 50, 74 ),
		17 => array( 6, 30, 54, 78 ),
		18 => array( 6, 30, 56, 82 ),
		19 => array( 6, 30, 58, 86 ),
		20 => array( 6, 34, 62, 90 ),
	);
}

/**
 * Spare bits after the last codeword, by version.
 *
 * @param int $version QR version.
 * @return int
 */
function lynbro_login_guard_qr_remainder_bits( $version ) {
	if ( 1 === $version ) {
		return 0;
	}
	if ( $version <= 6 ) {
		return 7;
	}
	if ( $version <= 13 ) {
		return 0;
	}
	return 3; // Versions 14-20.
}

/**
 * How many data codewords a version holds at level M.
 *
 * @param int $version QR version.
 * @return int
 */
function lynbro_login_guard_qr_data_capacity( $version ) {
	$table = lynbro_login_guard_qr_ec_table();
	if ( ! isset( $table[ $version ] ) ) {
		return 0;
	}
	list( , , $g1_blocks, $g1_size, $g2_blocks, $g2_size ) = $table[ $version ];
	return ( $g1_blocks * $g1_size ) + ( $g2_blocks * $g2_size );
}

/**
 * The smallest version that fits this many bytes in byte mode.
 *
 * @param int $bytes Payload length.
 * @return int Version, or 0 when the payload is too long for version 20.
 */
function lynbro_login_guard_qr_pick_version( $bytes ) {
	foreach ( array_keys( lynbro_login_guard_qr_ec_table() ) as $version ) {
		$count_bits = $version < 10 ? 8 : 16;
		$needed     = 4 + $count_bits + ( $bytes * 8 );
		if ( $needed <= lynbro_login_guard_qr_data_capacity( $version ) * 8 ) {
			return $version;
		}
	}
	return 0;
}

/* -------------------------------------------------------------------------
 * Arithmetic in GF(256), which is where the error correction lives
 * ---------------------------------------------------------------------- */

/**
 * Log and antilog tables for GF(256) with the QR primitive polynomial.
 *
 * @return array{exp:array<int,int>,log:array<int,int>}
 */
function lynbro_login_guard_qr_gf() {
	static $tables = null;
	if ( null !== $tables ) {
		return $tables;
	}
	$exp = array_fill( 0, 512, 0 );
	$log = array_fill( 0, 256, 0 );
	$x   = 1;
	for ( $i = 0; $i < 255; $i++ ) {
		$exp[ $i ] = $x;
		$log[ $x ] = $i;
		$x        <<= 1;
		if ( $x & 0x100 ) {
			$x ^= 0x11D; // The primitive polynomial QR uses.
		}
	}
	for ( $i = 255; $i < 512; $i++ ) {
		$exp[ $i ] = $exp[ $i - 255 ];
	}
	$tables = array( 'exp' => $exp, 'log' => $log );
	return $tables;
}

/**
 * Multiply two field elements.
 *
 * @param int $a First operand.
 * @param int $b Second operand.
 * @return int
 */
function lynbro_login_guard_qr_gf_mul( $a, $b ) {
	if ( 0 === $a || 0 === $b ) {
		return 0;
	}
	$gf = lynbro_login_guard_qr_gf();
	return $gf['exp'][ ( $gf['log'][ $a ] + $gf['log'][ $b ] ) % 255 ];
}

/**
 * The generator polynomial for a given number of error-correction codewords.
 *
 * Built as the product of (x - alpha^i), accumulated with the constant term
 * first because that is the natural way to write the multiplication, then
 * turned round on the way out: the division below wants the leading
 * coefficient first, and getting that backwards produces plausible-looking
 * codewords that no scanner can correct.
 *
 * @param int $degree How many EC codewords.
 * @return int[] Coefficients, highest degree first.
 */
function lynbro_login_guard_qr_generator( $degree ) {
	$gf   = lynbro_login_guard_qr_gf();
	$poly = array( 1 );
	for ( $i = 0; $i < $degree; $i++ ) {
		$next = array_fill( 0, count( $poly ) + 1, 0 );
		foreach ( $poly as $index => $coefficient ) {
			$next[ $index ]     ^= lynbro_login_guard_qr_gf_mul( $coefficient, $gf['exp'][ $i ] );
			$next[ $index + 1 ] ^= $coefficient;
		}
		$poly = $next;
	}
	return array_reverse( $poly );
}

/**
 * The error-correction codewords for one block.
 *
 * @param int[] $data   Data codewords.
 * @param int   $degree How many EC codewords to produce.
 * @return int[]
 */
function lynbro_login_guard_qr_ec_codewords( $data, $degree ) {
	$generator = lynbro_login_guard_qr_generator( $degree );
	$remainder = array_merge( $data, array_fill( 0, $degree, 0 ) );

	for ( $i = 0; $i < count( $data ); $i++ ) {
		$lead = $remainder[ $i ];
		if ( 0 === $lead ) {
			continue;
		}
		foreach ( $generator as $index => $coefficient ) {
			$remainder[ $i + $index ] ^= lynbro_login_guard_qr_gf_mul( $coefficient, $lead );
		}
	}
	return array_slice( $remainder, count( $data ), $degree );
}

/* -------------------------------------------------------------------------
 * Turning a string into the final stream of codewords
 * ---------------------------------------------------------------------- */

/**
 * Encode the payload as byte-mode data codewords, padded to capacity.
 *
 * @param string $text    Payload.
 * @param int    $version QR version.
 * @return int[]
 */
function lynbro_login_guard_qr_data_codewords( $text, $version ) {
	$count_bits = $version < 10 ? 8 : 16;
	$length     = strlen( $text );
	$capacity   = lynbro_login_guard_qr_data_capacity( $version );

	$bits = '0100'; // Byte mode.
	$bits .= str_pad( decbin( $length ), $count_bits, '0', STR_PAD_LEFT );
	for ( $i = 0; $i < $length; $i++ ) {
		$bits .= str_pad( decbin( ord( $text[ $i ] ) ), 8, '0', STR_PAD_LEFT );
	}

	// Terminator: up to four zero bits, fewer if there is no room.
	$bits .= str_repeat( '0', min( 4, ( $capacity * 8 ) - strlen( $bits ) ) );
	// Round up to a whole byte.
	if ( strlen( $bits ) % 8 ) {
		$bits .= str_repeat( '0', 8 - ( strlen( $bits ) % 8 ) );
	}

	$codewords = array();
	foreach ( str_split( $bits, 8 ) as $byte ) {
		$codewords[] = bindec( $byte );
	}
	// Fill the rest with the two pad bytes the standard names, alternating.
	$pad = array( 0xEC, 0x11 );
	$i   = 0;
	while ( count( $codewords ) < $capacity ) {
		$codewords[] = $pad[ $i % 2 ];
		$i++;
	}
	return $codewords;
}

/**
 * Split the data into blocks, add error correction and interleave the result.
 *
 * @param int[] $data    Data codewords.
 * @param int   $version QR version.
 * @return int[] The final codeword stream.
 */
function lynbro_login_guard_qr_interleave( $data, $version ) {
	$table = lynbro_login_guard_qr_ec_table();
	list( , $ec_per_block, $g1_blocks, $g1_size, $g2_blocks, $g2_size ) = $table[ $version ];

	$blocks    = array();
	$ec_blocks = array();
	$offset    = 0;

	foreach ( array( array( $g1_blocks, $g1_size ), array( $g2_blocks, $g2_size ) ) as $group ) {
		list( $count, $size ) = $group;
		for ( $b = 0; $b < $count; $b++ ) {
			$block       = array_slice( $data, $offset, $size );
			$offset     += $size;
			$blocks[]    = $block;
			$ec_blocks[] = lynbro_login_guard_qr_ec_codewords( $block, $ec_per_block );
		}
	}

	$out     = array();
	$longest = max( array_map( 'count', $blocks ) );
	for ( $i = 0; $i < $longest; $i++ ) {
		foreach ( $blocks as $block ) {
			if ( isset( $block[ $i ] ) ) {
				$out[] = $block[ $i ];
			}
		}
	}
	for ( $i = 0; $i < $ec_per_block; $i++ ) {
		foreach ( $ec_blocks as $block ) {
			if ( isset( $block[ $i ] ) ) {
				$out[] = $block[ $i ];
			}
		}
	}
	return $out;
}

/* -------------------------------------------------------------------------
 * Laying the modules out
 * ---------------------------------------------------------------------- */

/**
 * A blank grid: null means "nothing placed here yet".
 *
 * @param int $size Grid side.
 * @return array<int,array<int,int|null>>
 */
function lynbro_login_guard_qr_blank( $size ) {
	return array_fill( 0, $size, array_fill( 0, $size, null ) );
}

/**
 * Place the finder patterns, separators, timing patterns and the dark module.
 *
 * @param array<int,array<int,int|null>> $grid    Grid, by reference.
 * @param array<int,array<int,bool>>     $reserved Function-pattern map, by reference.
 * @param int                            $version QR version.
 * @return void
 */
function lynbro_login_guard_qr_place_function_patterns( &$grid, &$reserved, $version ) {
	$size = count( $grid );

	// Three finder patterns, each with its separator.
	foreach ( array( array( 0, 0 ), array( 0, $size - 7 ), array( $size - 7, 0 ) ) as $origin ) {
		list( $top, $left ) = $origin;
		for ( $r = -1; $r <= 7; $r++ ) {
			for ( $c = -1; $c <= 7; $c++ ) {
				$row = $top + $r;
				$col = $left + $c;
				if ( $row < 0 || $row >= $size || $col < 0 || $col >= $size ) {
					continue;
				}
				$in_ring   = ( 0 === $r || 6 === $r || 0 === $c || 6 === $c ) && ( $r >= 0 && $r <= 6 && $c >= 0 && $c <= 6 );
				$in_centre = $r >= 2 && $r <= 4 && $c >= 2 && $c <= 4;
				$grid[ $row ][ $col ]     = ( $in_ring || $in_centre ) ? 1 : 0;
				$reserved[ $row ][ $col ] = true;
			}
		}
	}

	// Timing patterns.
	for ( $i = 8; $i < $size - 8; $i++ ) {
		$bit                  = ( 0 === $i % 2 ) ? 1 : 0;
		$grid[ 6 ][ $i ]      = $bit;
		$reserved[ 6 ][ $i ]  = true;
		$grid[ $i ][ 6 ]      = $bit;
		$reserved[ $i ][ 6 ]  = true;
	}

	// Alignment patterns, skipping the ones that would sit on a finder.
	$centres = lynbro_login_guard_qr_alignment_table()[ $version ];
	foreach ( $centres as $row_centre ) {
		foreach ( $centres as $col_centre ) {
			$on_finder = ( 6 === $row_centre && 6 === $col_centre )
				|| ( 6 === $row_centre && $col_centre === $size - 7 )
				|| ( $row_centre === $size - 7 && 6 === $col_centre );
			if ( $on_finder ) {
				continue;
			}
			for ( $r = -2; $r <= 2; $r++ ) {
				for ( $c = -2; $c <= 2; $c++ ) {
					$row = $row_centre + $r;
					$col = $col_centre + $c;
					$dark = ( 2 === max( abs( $r ), abs( $c ) ) ) || ( 0 === $r && 0 === $c );
					$grid[ $row ][ $col ]     = $dark ? 1 : 0;
					$reserved[ $row ][ $col ] = true;
				}
			}
		}
	}

	// Reserve the format-information areas, including the always-dark module
	// at (size-8, 8), which sits inside the second copy's run.
	for ( $i = 0; $i <= 8; $i++ ) {
		if ( 6 !== $i ) {
			$reserved[ 8 ][ $i ] = true;
			$reserved[ $i ][ 8 ] = true;
		}
	}
	for ( $i = 0; $i < 8; $i++ ) {
		$reserved[ 8 ][ $size - 1 - $i ] = true;
		$reserved[ $size - 1 - $i ][ 8 ] = true;
	}

	// Version information, from version 7 upwards.
	if ( $version >= 7 ) {
		$bits = lynbro_login_guard_qr_version_bits( $version );
		for ( $i = 0; $i < 18; $i++ ) {
			$bit = ( $bits >> $i ) & 1;
			$row = intdiv( $i, 3 );
			$col = $size - 11 + ( $i % 3 );
			$grid[ $row ][ $col ]     = $bit;
			$reserved[ $row ][ $col ] = true;
			$grid[ $col ][ $row ]     = $bit;
			$reserved[ $col ][ $row ] = true;
		}
	}
}

/**
 * The eighteen version-information bits, BCH(18,6) coded.
 *
 * @param int $version QR version.
 * @return int
 */
function lynbro_login_guard_qr_version_bits( $version ) {
	$remainder = $version;
	for ( $i = 0; $i < 12; $i++ ) {
		$remainder = ( $remainder << 1 ) ^ ( ( ( $remainder >> 11 ) & 1 ) * 0x1F25 );
	}
	return ( $version << 12 ) | $remainder;
}

/**
 * The fifteen format-information bits for level M and a given mask.
 *
 * @param int $mask Mask pattern, 0-7.
 * @return int
 */
function lynbro_login_guard_qr_format_bits( $mask ) {
	$data      = ( 0b00 << 3 ) | $mask; // 00 is error-correction level M.
	$remainder = $data;
	for ( $i = 0; $i < 10; $i++ ) {
		$remainder = ( $remainder << 1 ) ^ ( ( ( $remainder >> 9 ) & 1 ) * 0x537 );
	}
	return ( ( $data << 10 ) | $remainder ) ^ 0x5412;
}

/**
 * Write the format information into its two copies.
 *
 * @param array<int,array<int,int|null>> $grid Grid, by reference.
 * @param int                            $mask Mask pattern.
 * @return void
 */
function lynbro_login_guard_qr_place_format( &$grid, $mask ) {
	$size = count( $grid );
	$bits = lynbro_login_guard_qr_format_bits( $mask );

	for ( $i = 0; $i < 15; $i++ ) {
		$bit = ( $bits >> $i ) & 1;

		// One copy runs down column 8, jumping over the timing row.
		if ( $i < 6 ) {
			$grid[ $i ][8] = $bit;
		} elseif ( $i < 8 ) {
			$grid[ $i + 1 ][8] = $bit;
		} else {
			$grid[ $size - 15 + $i ][8] = $bit;
		}

		// The other runs along row 8, from the right edge back to the left.
		if ( $i < 8 ) {
			$grid[8][ $size - 1 - $i ] = $bit;
		} elseif ( 8 === $i ) {
			$grid[8][7] = $bit;
		} else {
			$grid[8][ 14 - $i ] = $bit;
		}
	}

	// The module that is dark in every symbol, written last so nothing above
	// can have quietly cleared it.
	$grid[ $size - 8 ][8] = 1;
}

/**
 * Walk the data stream into the grid, two columns at a time, bottom to top.
 *
 * @param array<int,array<int,int|null>> $grid     Grid, by reference.
 * @param array<int,array<int,bool>>     $reserved Function-pattern map.
 * @param int[]                          $codewords Final codeword stream.
 * @param int                            $version  QR version.
 * @return void
 */
function lynbro_login_guard_qr_place_data( &$grid, $reserved, $codewords, $version ) {
	$size = count( $grid );

	$bits = '';
	foreach ( $codewords as $codeword ) {
		$bits .= str_pad( decbin( $codeword ), 8, '0', STR_PAD_LEFT );
	}
	$bits .= str_repeat( '0', lynbro_login_guard_qr_remainder_bits( $version ) );

	$index = 0;
	$total = strlen( $bits );
	$upward = true;

	for ( $right = $size - 1; $right > 0; $right -= 2 ) {
		if ( 6 === $right ) {
			$right--; // The vertical timing pattern is not part of a column pair.
		}
		for ( $step = 0; $step < $size; $step++ ) {
			$row = $upward ? ( $size - 1 - $step ) : $step;
			foreach ( array( $right, $right - 1 ) as $col ) {
				if ( ! empty( $reserved[ $row ][ $col ] ) ) {
					continue;
				}
				$grid[ $row ][ $col ] = $index < $total ? (int) $bits[ $index ] : 0;
				$index++;
			}
		}
		$upward = ! $upward;
	}
}

/**
 * Does this module get flipped under the given mask?
 *
 * @param int $mask Mask pattern, 0-7.
 * @param int $row  Row.
 * @param int $col  Column.
 * @return bool
 */
function lynbro_login_guard_qr_mask_applies( $mask, $row, $col ) {
	switch ( $mask ) {
		case 0:
			return 0 === ( $row + $col ) % 2;
		case 1:
			return 0 === $row % 2;
		case 2:
			return 0 === $col % 3;
		case 3:
			return 0 === ( $row + $col ) % 3;
		case 4:
			return 0 === ( intdiv( $row, 2 ) + intdiv( $col, 3 ) ) % 2;
		case 5:
			return 0 === ( ( $row * $col ) % 2 ) + ( ( $row * $col ) % 3 );
		case 6:
			return 0 === ( ( ( $row * $col ) % 2 ) + ( ( $row * $col ) % 3 ) ) % 2;
		default:
			return 0 === ( ( ( $row + $col ) % 2 ) + ( ( $row * $col ) % 3 ) ) % 2;
	}
}

/**
 * The four penalty rules, summed. Lower is a code that scanners like better.
 *
 * @param array<int,array<int,int>> $grid Finished grid.
 * @return int
 */
function lynbro_login_guard_qr_penalty( $grid ) {
	$size  = count( $grid );
	$score = 0;

	// Rule 1: runs of five or more of the same colour.
	for ( $pass = 0; $pass < 2; $pass++ ) {
		for ( $a = 0; $a < $size; $a++ ) {
			$run_value = -1;
			$run       = 0;
			for ( $b = 0; $b < $size; $b++ ) {
				$value = 0 === $pass ? $grid[ $a ][ $b ] : $grid[ $b ][ $a ];
				if ( $value === $run_value ) {
					$run++;
					if ( 5 === $run ) {
						$score += 3;
					} elseif ( $run > 5 ) {
						$score++;
					}
				} else {
					$run_value = $value;
					$run       = 1;
				}
			}
		}
	}

	// Rule 2: any two-by-two block of one colour.
	for ( $row = 0; $row < $size - 1; $row++ ) {
		for ( $col = 0; $col < $size - 1; $col++ ) {
			$value = $grid[ $row ][ $col ];
			if ( $value === $grid[ $row ][ $col + 1 ]
				&& $value === $grid[ $row + 1 ][ $col ]
				&& $value === $grid[ $row + 1 ][ $col + 1 ] ) {
				$score += 3;
			}
		}
	}

	// Rule 3: the finder-like sequence, in either direction.
	$patterns = array(
		array( 1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0 ),
		array( 0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1 ),
	);
	for ( $pass = 0; $pass < 2; $pass++ ) {
		for ( $a = 0; $a < $size; $a++ ) {
			for ( $b = 0; $b <= $size - 11; $b++ ) {
				foreach ( $patterns as $pattern ) {
					$hit = true;
					for ( $k = 0; $k < 11; $k++ ) {
						$value = 0 === $pass ? $grid[ $a ][ $b + $k ] : $grid[ $b + $k ][ $a ];
						if ( $value !== $pattern[ $k ] ) {
							$hit = false;
							break;
						}
					}
					if ( $hit ) {
						$score += 40;
					}
				}
			}
		}
	}

	// Rule 4: how far the balance of dark to light is from half and half.
	$dark = 0;
	foreach ( $grid as $row ) {
		$dark += array_sum( $row );
	}
	$percent = ( $dark * 100 ) / ( $size * $size );
	$score  += ( (int) ( abs( $percent - 50 ) / 5 ) ) * 10;

	return $score;
}

/**
 * Encode a string as a QR matrix.
 *
 * @param string   $text  Payload, at most what version 20 holds at level M.
 * @param int|null $force Use this mask instead of choosing one. For the tests,
 *                        which compare every mask against another encoder.
 * @return array<int,array<int,int>> Rows of 0/1, or an empty array on failure.
 */
function lynbro_login_guard_qr_matrix( $text, $force = null ) {
	$text    = (string) $text;
	$version = lynbro_login_guard_qr_pick_version( strlen( $text ) );
	if ( 0 === $version ) {
		return array();
	}

	$codewords = lynbro_login_guard_qr_interleave(
		lynbro_login_guard_qr_data_codewords( $text, $version ),
		$version
	);

	$size     = ( $version * 4 ) + 17;
	$base     = lynbro_login_guard_qr_blank( $size );
	$reserved = array_fill( 0, $size, array_fill( 0, $size, false ) );

	lynbro_login_guard_qr_place_function_patterns( $base, $reserved, $version );
	lynbro_login_guard_qr_place_data( $base, $reserved, $codewords, $version );

	$best       = null;
	$best_score = null;
	$masks      = ( null === $force ) ? range( 0, 7 ) : array( max( 0, min( 7, (int) $force ) ) );

	foreach ( $masks as $mask ) {
		$candidate = $base;
		for ( $row = 0; $row < $size; $row++ ) {
			for ( $col = 0; $col < $size; $col++ ) {
				if ( empty( $reserved[ $row ][ $col ] ) && lynbro_login_guard_qr_mask_applies( $mask, $row, $col ) ) {
					$candidate[ $row ][ $col ] ^= 1;
				}
			}
		}
		lynbro_login_guard_qr_place_format( $candidate, $mask );

		$score = lynbro_login_guard_qr_penalty( $candidate );
		if ( null === $best_score || $score < $best_score ) {
			$best_score = $score;
			$best       = $candidate;
		}
	}

	return is_array( $best ) ? $best : array();
}

/**
 * Render a payload as an inline SVG QR code.
 *
 * The whole picture is one path, so the markup stays small enough to sit in the
 * page without a request of its own — which is the point: no request means no
 * chance of the secret travelling anywhere.
 *
 * @param string $text  Payload.
 * @param int    $scale Pixels per module.
 * @param string $label Accessible name for the image.
 * @return string SVG markup, or an empty string when the payload will not fit.
 */
function lynbro_login_guard_qr_svg( $text, $scale = 5, $label = '' ) {
	$matrix = lynbro_login_guard_qr_matrix( $text );
	if ( ! $matrix ) {
		return '';
	}
	$scale  = max( 1, min( 20, (int) $scale ) );
	$quiet  = 4;
	$size   = count( $matrix );
	$side   = ( $size + ( $quiet * 2 ) ) * $scale;

	$path = '';
	foreach ( $matrix as $row => $cells ) {
		foreach ( $cells as $col => $value ) {
			if ( $value ) {
				$path .= sprintf(
					'M%d %dh%dv%dh-%dz',
					( $col + $quiet ) * $scale,
					( $row + $quiet ) * $scale,
					$scale,
					$scale,
					$scale
				);
			}
		}
	}

	return sprintf(
		'<svg xmlns="http://www.w3.org/2000/svg" width="%1$d" height="%1$d" viewBox="0 0 %1$d %1$d" role="img" aria-label="%2$s">'
		. '<rect width="%1$d" height="%1$d" fill="#ffffff"/><path d="%3$s" fill="#000000"/></svg>',
		$side,
		esc_attr( $label ),
		esc_attr( $path )
	);
}
