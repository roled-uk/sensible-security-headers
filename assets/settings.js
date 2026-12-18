/* global jQuery, sensible_security_headers_preview */
( function ( $ ) {
	'use strict';

	$( function () {
		var form = $( '#sensible-security-headers-form' );
		var preview = $( '#sensible-security-headers-preview' );
		var timer;
		var request;

		form.on( 'input change', ':input', function () {
			window.clearTimeout( timer );
			if ( request ) {
				request.abort();
			}
			timer = window.setTimeout( function () {
				var settings = {};
				form.serializeArray().forEach( function ( field ) {
					var key = field.name.match( /^sensible_security_headers_settings\[([a-z_]+)\]$/ );
					if ( key ) {
						settings[ key[ 1 ] ] = field.value;
					}
				} );
				request = $.post( sensible_security_headers_preview.url, {
					action: 'sensible_security_headers_preview',
					nonce: sensible_security_headers_preview.nonce,
					settings: settings
				} ).done( function ( response ) {
					preview.text( response.success ? response.data.text : sensible_security_headers_preview.error );
				} ).fail( function ( xhr, status ) {
					if ( 'abort' !== status ) {
						preview.text( sensible_security_headers_preview.error );
					}
				} );
			}, 200 );
		} );
	} );
}( jQuery ) );
