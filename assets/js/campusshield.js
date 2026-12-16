/* CampusShield Client Script - Offline Vanilla JS
 * Enforces form resets on navigation/pageshow, swipeable auth slides,
 * live class search, password visibility toggles, modals, and dropzones.
 */
(function () {
    'use strict';

    function resetAllFormsAndErrors(clearErrors, forceEmptyAll) {
        document.querySelectorAll('form').forEach(function (form) {
            if (form.dataset.noAutoReset === 'true') {
                return;
            }
            form.reset();
            var shouldEmpty = forceEmptyAll || form.dataset.alwaysEmpty === 'true';
            if (!shouldEmpty) {
                return;
            }
            form.querySelectorAll('input, textarea, select').forEach(function (el) {
                var type = (el.type || '').toLowerCase();
                if (type === 'hidden' || type === 'submit' || type === 'button') {
                    return;
                }
                if (el.tagName === 'SELECT') {
                    if (el.dataset.defaultReset !== undefined) {
                        el.value = el.dataset.defaultReset;
                    } else if (el.options.length > 0 && el.dataset.preserveOptions !== 'true') {
                        el.selectedIndex = 0;
                    }
                } else if (type === 'checkbox' || type === 'radio') {
                    el.checked = false;
                } else if (type !== 'color') {
                    el.value = '';
                }
            });
        });

        if (clearErrors) {
            document.querySelectorAll('.cs-alert[data-clear-on-back="true"], .cs-field-error').forEach(function (el) {
                el.remove();
            });
        }
    }

    // Teacher's requirement: reset all forms and clear errors on pageshow (Back/Forward/reload)
    window.addEventListener('pageshow', function (event) {
        var navEntries = (window.performance && performance.getEntriesByType)
            ? performance.getEntriesByType('navigation') : [];
        var isBackForward = Boolean(event.persisted || (navEntries.length > 0 && navEntries[0].type === 'back_forward'));
        resetAllFormsAndErrors(isBackForward, isBackForward);
    });

    window.addEventListener('pagehide', function () {
        resetAllFormsAndErrors(true, true);
    });

    document.addEventListener('DOMContentLoaded', function () {
        // Password visibility toggles
        document.querySelectorAll('[data-toggle-pw]').forEach(function (btn) {
            btn.addEventListener('click', function () {
                var target = document.getElementById(btn.getAttribute('data-toggle-pw'));
                if (!target) return;
                var showing = target.type === 'text';
                target.type = showing ? 'password' : 'text';
                btn.setAttribute('aria-label', showing ? 'Show password' : 'Hide password');
            });
        });

        // Auth panel switcher (Login <-> Sign Up <-> Forgot Password)
        var authPanels = document.querySelectorAll('[data-auth-panel]');
        document.querySelectorAll('[data-switch-auth]').forEach(function (trigger) {
            trigger.addEventListener('click', function () {
                var targetName = trigger.getAttribute('data-switch-auth');
                document.querySelectorAll('.cs-auth-right .cs-alert').forEach(function (alertEl) {
                    alertEl.remove();
                });
                authPanels.forEach(function (panel) {
                    panel.querySelectorAll('form').forEach(function (f) {
                        f.reset();
                        f.querySelectorAll('input, textarea, select').forEach(function (el) {
                            var t = (el.type || '').toLowerCase();
                            if (t !== 'hidden' && t !== 'submit' && t !== 'button') {
                                if (el.tagName === 'SELECT') el.selectedIndex = 0;
                                else if (t === 'checkbox' || t === 'radio') el.checked = false;
                                else el.value = '';
                            }
                        });
                    });
                    panel.querySelectorAll('.cs-alert, .cs-field-error').forEach(function (err) { err.remove(); });
                    if (panel.getAttribute('data-auth-panel') === targetName) {
                        panel.classList.remove('cs-hidden');
                    } else {
                        panel.classList.add('cs-hidden');
                    }
                });
            });
        });

        // Swipeable Vision / Mission / Objectives slider
        var viewport = document.getElementById('cs-slides-viewport');
        var track = document.getElementById('cs-slides-track');
        var dots = document.querySelectorAll('[data-slide-dot]');
        if (viewport && track && dots.length > 0) {
            var currentSlide = 0;
            var totalSlides = dots.length;
            var startX = 0;
            var dragging = false;

            function goToSlide(idx) {
                currentSlide = (idx + totalSlides) % totalSlides;
                track.style.transform = 'translateX(-' + (currentSlide * 100) + '%)';
                dots.forEach(function (d, i) {
                    d.classList.toggle('is-active', i === currentSlide);
                });
            }

            dots.forEach(function (dot) {
                dot.addEventListener('click', function () {
                    goToSlide(parseInt(dot.getAttribute('data-slide-dot'), 10) || 0);
                });
            });

            viewport.addEventListener('pointerdown', function (e) {
                dragging = true;
                startX = e.clientX;
            });
            viewport.addEventListener('pointerup', function (e) {
                if (!dragging) return;
                dragging = false;
                var diff = e.clientX - startX;
                if (Math.abs(diff) > 35) {
                    goToSlide(diff < 0 ? currentSlide + 1 : currentSlide - 1);
                }
            });
            viewport.addEventListener('pointerleave', function () { dragging = false; });
        }

        // Sidebar mobile toggle
        var sidebar = document.getElementById('cs-sidebar');
        var mobileMenuBtn = document.getElementById('cs-mobile-menu-btn');
        if (sidebar && mobileMenuBtn) {
            mobileMenuBtn.addEventListener('click', function () {
                sidebar.classList.toggle('is-open');
            });
        }

        // Top-right user dropdown
        var userTrigger = document.getElementById('cs-user-trigger');
        var userDropdown = document.getElementById('cs-user-dropdown');
        if (userTrigger && userDropdown) {
            userTrigger.addEventListener('click', function (e) {
                e.stopPropagation();
                userDropdown.classList.toggle('is-open');
            });
            document.addEventListener('click', function () {
                userDropdown.classList.remove('is-open');
            });
        }

        // Live class search filter
        var classSearch = document.getElementById('cs-class-search');
        if (classSearch) {
            classSearch.addEventListener('input', function () {
                var q = classSearch.value.trim().toLowerCase();
                var cards = document.querySelectorAll('[data-class-card]');
                var visibleCount = 0;
                cards.forEach(function (card) {
                    var hay = (card.getAttribute('data-class-search') || '').toLowerCase();
                    var show = q === '' || hay.indexOf(q) !== -1;
                    card.classList.toggle('cs-hidden', !show);
                    if (show) visibleCount++;
                });
                var emptyNotice = document.getElementById('cs-class-empty');
                if (emptyNotice) {
                    emptyNotice.classList.toggle('cs-hidden', visibleCount > 0);
                }
            });
        }

        // Modal open/close helpers
        document.querySelectorAll('[data-open-modal]').forEach(function (btn) {
            btn.addEventListener('click', function () {
                var modal = document.getElementById(btn.getAttribute('data-open-modal'));
                if (!modal) return;
                modal.querySelectorAll('form').forEach(function (f) { f.reset(); });
                var docTypeInput = modal.querySelector('input[name="document_type"]');
                var actionInput = modal.querySelector('input[name="action_type"]');
                var titleEl = modal.querySelector('[data-modal-doc-label]');
                if (docTypeInput && btn.dataset.docType) docTypeInput.value = btn.dataset.docType;
                if (actionInput && btn.dataset.actionType) actionInput.value = btn.dataset.actionType;
                if (titleEl && btn.dataset.docLabel) titleEl.textContent = btn.dataset.docLabel;
                var evalClassId = modal.querySelector('input[name="class_id"]');
                var evalLabel = modal.querySelector('[data-eval-class-label]');
                if (evalClassId && btn.dataset.classId) evalClassId.value = btn.dataset.classId;
                if (evalLabel && btn.dataset.classLabel) evalLabel.textContent = btn.dataset.classLabel;
                modal.classList.add('is-open');
            });
        });

        document.querySelectorAll('[data-close-modal]').forEach(function (btn) {
            btn.addEventListener('click', function () {
                var modal = btn.closest('.cs-modal-backdrop');
                if (!modal) return;
                modal.querySelectorAll('form').forEach(function (f) { f.reset(); });
                modal.classList.remove('is-open');
            });
        });

        // Confirm on deactivate / sensitive form submit
        document.querySelectorAll('form[data-confirm]').forEach(function (form) {
            form.addEventListener('submit', function (e) {
                if (!window.confirm(form.getAttribute('data-confirm'))) {
                    e.preventDefault();
                }
            });
        });

        // Drag and drop image upload previews
        document.querySelectorAll('[data-dropzone]').forEach(function (zone) {
            var input = zone.querySelector('input[type="file"]');
            var preview = zone.querySelector('[data-preview-img]');
            if (!input) return;

            zone.addEventListener('click', function (e) {
                if (e.target !== input) input.click();
            });
            zone.addEventListener('dragover', function (e) {
                e.preventDefault();
                zone.classList.add('is-dragover');
            });
            zone.addEventListener('dragleave', function () {
                zone.classList.remove('is-dragover');
            });
            zone.addEventListener('drop', function (e) {
                e.preventDefault();
                zone.classList.remove('is-dragover');
                if (e.dataTransfer && e.dataTransfer.files.length > 0) {
                    input.files = e.dataTransfer.files;
                    input.dispatchEvent(new Event('change'));
                }
            });
            input.addEventListener('change', function () {
                if (!preview || !input.files || !input.files[0]) return;
                var file = input.files[0];
                if (file.size > 2 * 1024 * 1024) {
                    window.alert('Image exceeds the 2 MB limit.');
                    input.value = '';
                    return;
                }
                var reader = new FileReader();
                reader.onload = function (ev) {
                    preview.src = ev.target.result;
                    preview.classList.remove('cs-hidden');
                };
                reader.readAsDataURL(file);
            });
        });

        // Public navbar mobile toggle
        var pubToggle = document.getElementById('cs-pub-menu-btn');
        var pubLinks = document.getElementById('cs-pub-links');
        if (pubToggle && pubLinks) {
            pubToggle.addEventListener('click', function () {
                pubLinks.classList.toggle('is-open');
            });
        }

        // Loading state on standard form submit (excluding download forms)
        document.querySelectorAll('form').forEach(function (form) {
            form.addEventListener('submit', function () {
                if (form.dataset.noLoading === 'true') return;
                var btn = form.querySelector('button[type="submit"]');
                if (btn) {
                    btn.dataset.origText = btn.textContent;
                }
            });
        });
    });
})();
