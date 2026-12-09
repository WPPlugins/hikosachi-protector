/* Hikosachi Protector: 設定画面の「コピー」ボタン（v3.9.1〜）。data-hikosachi-copy に書いた ID の欄の文字をコピーする */
(function () {
	'use strict';
	var show = function (button, attr) {
		if (!button.hasAttribute('data-hikosachi-label')) {
			button.setAttribute('data-hikosachi-label', button.textContent);
		}
		button.textContent = button.getAttribute(attr) || button.getAttribute('data-hikosachi-label');
		window.clearTimeout(button.hikosachiTimer);
		button.hikosachiTimer = window.setTimeout(function () {
			button.textContent = button.getAttribute('data-hikosachi-label');
		}, 3000);
	};
	document.addEventListener('click', function (event) {
		var button = event.target.closest ? event.target.closest('[data-hikosachi-copy]') : null;
		if (!button) {
			return;
		}
		var field = document.getElementById(button.getAttribute('data-hikosachi-copy'));
		if (!field) {
			return;
		}
		var fallback = function () {
			field.focus();
			field.select();
			var copied = false;
			try {
				copied = document.execCommand('copy');
			} catch (e) {
				copied = false;
			}
			show(button, copied ? 'data-hikosachi-copied' : 'data-hikosachi-failed');
		};
		if (navigator.clipboard && window.isSecureContext) {
			navigator.clipboard.writeText(field.value).then(function () {
				show(button, 'data-hikosachi-copied');
			}, fallback);
		} else {
			fallback();
		}
	});
}());
