<?php
/**
 * Runs when the plugin is deleted via the WordPress admin. Removes the settings and any single-use challenge markers.
 */
if (!defined('WP_UNINSTALL_PLUGIN')) exit;

delete_option('intrpow_captcha');

global $wpdb;
$wpdb->query($wpdb->prepare("DELETE FROM {$wpdb->options} WHERE option_name LIKE %s", $wpdb->esc_like('intrpow_used_') . '%')); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
