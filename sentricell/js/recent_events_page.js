function escapeHtml(str) {
        return String(str ?? '')
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#039;');
}

/** input[type=date] only accepts YYYY-MM-DD; DB may return other strings */
function normalizeDateInputValue(v) {
        if (v == null || v === '') return '';
        var s = String(v).trim();
        if (/^\d{4}-\d{2}-\d{2}$/.test(s)) return s;
        var d = new Date(s);
        if (!isNaN(d.getTime())) {
            return d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0');
        }
        return '';
}

function rfidUidToDisplayLabel(uid, badgeNumber) {
        const map = window.RFID_UID_TO_TAG || {};
        const fromBadge = function () {
            const b = String(badgeNumber || '').trim();
            if (/^(VIS|PER)-/i.test(b)) {
                return b.toUpperCase().replace(/[^A-Z0-9\-]/g, '');
            }
            return '';
        };
        if (uid === null || uid === undefined || uid === '') {
            return fromBadge() || 'N/A';
        }
        const k = String(uid).toUpperCase().replace(/[^0-9A-F]/g, '');
        if (k && map[k]) return map[k];
        return fromBadge() || String(uid);
}

function monitoringTypeIsHold(eventType) {
        var t = String(eventType || '').toLowerCase();
        return t === 'unauthorized' || t === 'anomaly detected';
}

function formatMonitoringIoHold(data) {
        if (monitoringTypeIsHold(data.event_type)) return 'HOLD';
        var io = String(data.in_out || '').trim();
        if (io.toLowerCase() === 'in') return 'IN';
        if (io.toLowerCase() === 'out') return 'OUT';
        return io.toUpperCase();
}

function isVisitorDetailsRow(data) {
        if (data && Object.prototype.hasOwnProperty.call(data, '_auth_level_stored')) {
            var s = String(data._auth_level_stored == null ? '' : data._auth_level_stored).trim();
            if (s !== '') {
                return s.toLowerCase() === 'visitor';
            }
            return false;
        }
        return String(data.authorization_level || '').trim().toLowerCase() === 'visitor';
}

/** Monitoring log: only visitor logs are editable; personnel/staff rows are read-only. */
function canEditMonitoringLogEntry(data) {
        if (monitoringTypeIsHold(data.event_type)) {
            return false;
        }
        if (isVisitorDetailsRow(data)) {
            return true;
        }
        if (String(data.authorization_level || '').trim().toLowerCase() === 'visitor') {
            return true;
        }
        return false;
}

function openPersonnelModal(data) {
        const modal = document.getElementById('personnelModal');
        const body = document.getElementById('personnelModalBody');
        const footer = document.getElementById('personnelModalFooter');
        if (!modal || !body) return;
        const editBtn = document.getElementById('editPersonnelBtn');
        const deleteLink = document.getElementById('deletePersonnelLink');
        if (footer) footer.style.display = '';

        const etLc = String(data.event_type || '').toLowerCase();
        const isUnauthorized = etLc === 'unauthorized';
        const isAnomaly = etLc === 'anomaly detected';
        const nameTrim = String(data.name == null ? '' : data.name).trim();
        const anomalyMinimal = isAnomaly && (nameTrim === '' || nameTrim.toLowerCase() === 'unknown');
        const isVisitor = (data.authorization_level || '').toLowerCase() === 'visitor';
        const showVisitorPii = isVisitorDetailsRow(data);
        let rows;
        if (isUnauthorized || anomalyMinimal) {
            const alUnauth = String(data.authorization_level || '').trim();
            rows = [
                ['Timestamp', data.timestamp],
                ['IN/OUT/HOLD', 'HOLD'],
                ['Event Type', data.event_type]
            ];
            if (alUnauth !== '') {
                rows.push(['Authorization Level (registry)', alUnauth]);
            }
            rows.push(['RFID tag', rfidUidToDisplayLabel(data.uid, data.badge_number)], ['Message', data.message]);
        } else {
            rows = [
                ['Timestamp', data.timestamp],
                ['IN/OUT/HOLD', formatMonitoringIoHold(data)],
                ['Event Type', data.event_type],
                ['Authorization Level', data.authorization_level],
                ['Name', data.name]
            ];
            if (!isVisitor) {
                rows.push(['Badge Number', data.badge_number]);
            }
            rows.push(
                ['RFID tag', rfidUidToDisplayLabel(data.uid, data.badge_number)],
                ['Message', data.message]
            );

            if (showVisitorPii) {
                rows = rows.concat([
                    ['Visitor Contact No.', data.visitor_contact_no],
                    ['Visitor Date of Birth', data.visitor_date_of_birth],
                    ['Visitor Address', data.visitor_address],
                    ['Visitor Email', data.visitor_email],
                    ['Visiting To', data.visitor_visiting_to],
                    ['Relationship', data.visitor_relationship],
                    ['Proof of Identity', data.visitor_proof_id_path ? ('View: ' + data.visitor_proof_id_path) : null]
                ]);
            }
        }

        body.innerHTML = rows
            .map(function (r) {
                const label = escapeHtml(r[0]);
                let raw;
                if (r[0] === 'Name') {
                    const n = (r[1] === null || r[1] === undefined) ? '' : String(r[1]).trim();
                    raw = (n === '' || n.toLowerCase() === 'unknown') ? '--' : String(r[1]);
                } else {
                    raw = (r[1] === null || r[1] === undefined || r[1] === '') ? '--' : String(r[1]);
                }
                const value = escapeHtml(raw);
                return '<div style="display:grid; grid-template-columns: 160px 1fr; gap:10px; padding:6px 0; border-bottom:1px solid rgba(214,226,240,0.8);">' +
                    '<strong style="color: var(--text); font-weight:700;">' + label + '</strong>' +
                    '<div style="color: var(--text-2); white-space: normal;">' + value + '</div>' +
                '</div>';
            })
            .join('');

        if (deleteLink && data.id) {
            const logBase = window.LOG_PAGE_BASE || 'dashboard.php';
            deleteLink.href = logBase + '?delete_event=' + encodeURIComponent(data.id) + (logBase.indexOf('recent_events') !== -1 ? '#log-table' : '#recent-events');
        }

        const cardReturnedBtn = document.getElementById('cardReturnedBtn');
        if (cardReturnedBtn) {
            const etOk = (data.event_type || '').toLowerCase() === 'authorized';
            const ioOk = String(data.in_out || '').trim().toLowerCase() === 'out';
            const uidNorm = String(data.uid || '').replace(/[^0-9A-Fa-f]/g, '');
            const alreadyReturned = !!(data.visitor_card_returned_at && String(data.visitor_card_returned_at).trim() !== '');
            const showCardReturn = !monitoringTypeIsHold(data.event_type) && isVisitorDetailsRow(data) && etOk && ioOk && uidNorm.length >= 4 && !alreadyReturned;
            cardReturnedBtn.style.display = showCardReturn ? '' : 'none';
            cardReturnedBtn.onclick = showCardReturn ? function () {
                if (!confirm('Mark this visitor card as returned? The tag will be available for pre-registration again. The log row will not be changed.')) return;
                const form = document.createElement('form');
                form.method = 'POST';
                form.action = 'dashboard.php';
                const page = (window.LOG_PAGE_BASE || '').indexOf('recent_events') !== -1 ? 'recent_events' : 'dashboard';
                const uidEsc = escapeHtml(String(data.uid || ''));
                const idEsc = escapeHtml(String(data.id || ''));
                form.innerHTML = '<input type="hidden" name="action" value="visitor_card_return">' +
                    '<input type="hidden" name="event_id" value="' + idEsc + '">' +
                    '<input type="hidden" name="uid" value="' + uidEsc + '">' +
                    '<input type="hidden" name="return_after_card_return" value="' + page + '">';
                document.body.appendChild(form);
                form.submit();
            } : null;
        }

        if (editBtn) {
            var canEdit = canEditMonitoringLogEntry(data);
            editBtn.style.display = canEdit ? '' : 'none';
            editBtn.setAttribute('aria-hidden', canEdit ? 'false' : 'true');
            editBtn.title = canEdit ? '' : 'Personnel log entries cannot be edited from the monitoring log.';
            editBtn.onclick = function () {
                if (!canEditMonitoringLogEntry(data)) {
                    return;
                }
                if (footer) footer.style.display = 'none';
                const isVisitor = String(data.authorization_level || '').toLowerCase() === 'visitor';
                const relOptions = ['Family','Friend','Attorney','Guardian','Clergy','Other'];
                const vrStored = String(data.visitor_relationship || '').trim();
                if (vrStored && relOptions.indexOf(vrStored) === -1) {
                    relOptions.push(vrStored);
                }
                const relHtml = relOptions.map(function (r) {
                    const sel = (data.visitor_relationship || '') === r ? ' selected' : '';
                    return '<option value="' + escapeHtml(r) + '"' + sel + '>' + escapeHtml(r) + '</option>';
                }).join('');

                const curUidNorm = String(data.uid || '').toUpperCase().replace(/[^0-9A-F]/g, '');
                let uidMatchedInRegistry = false;
                let uidEditBlock = '<div class="form-group" id="editPersonnelUidGroup"><label>RFID tag *</label><select name="uid" id="edit_uid_select" required><option value="">â€” Select registry tag â€”</option>';
                (window.RFID_TAGS_PERSONNEL || []).forEach(function (t) {
                    const u = String(t.uid_hex || '').toUpperCase().replace(/[^0-9A-F]/g, '');
                    const sel = curUidNorm && u === curUidNorm ? ' selected' : '';
                    if (sel) uidMatchedInRegistry = true;
                    uidEditBlock += '<option value="' + escapeHtml(t.uid_hex) + '" data-kind="personnel"' + sel + '>' + escapeHtml(t.tag_code) + ' â€” ' + escapeHtml(t.uid_hex) + '</option>';
                });
                (window.RFID_TAGS_VISITOR || []).forEach(function (t) {
                    const u = String(t.uid_hex || '').toUpperCase().replace(/[^0-9A-F]/g, '');
                    const sel = curUidNorm && u === curUidNorm ? ' selected' : '';
                    if (sel) uidMatchedInRegistry = true;
                    uidEditBlock += '<option value="' + escapeHtml(t.uid_hex) + '" data-kind="visitor"' + sel + '>' + escapeHtml(t.tag_code) + ' â€” ' + escapeHtml(t.uid_hex) + '</option>';
                });
                if (curUidNorm && !uidMatchedInRegistry && data.uid) {
                    const isVis = String(data.authorization_level || '').toLowerCase() === 'visitor';
                    const hk = isVis ? 'visitor' : 'personnel';
                    const b = String(data.badge_number || '');
                    const lbl = (/^(VIS|PER)-/i.test(b) ? b.toUpperCase() + ' (historical UID â€” card may be back in pool)' : ('Stored UID â€” ' + curUidNorm.substring(0, Math.min(16, curUidNorm.length)) + 'â€¦'));
                    uidEditBlock += '<option value="' + escapeHtml(data.uid) + '" data-kind="' + hk + '" data-historical="1" selected>' + escapeHtml(lbl) + '</option>';
                }
                uidEditBlock += '</select></div>';

                var dobVal = normalizeDateInputValue(data.visitor_date_of_birth);
                body.innerHTML =
                    '<form id="editLogEventForm" method="POST" action="dashboard.php" enctype="multipart/form-data" class="form-grid" style="white-space:normal;" novalidate>' +
                        '<input type="hidden" name="action" value="update_event">' +
                        '<input type="hidden" name="return_after_edit" value="' + (((window.LOG_PAGE_BASE || '').indexOf('recent_events') !== -1) ? 'recent_events' : 'dashboard') + '">' +
                        '<input type="hidden" name="id" value="' + escapeHtml(data.id || '') + '">' +

                        '<div class="form-row">' +
                            '<div class="form-group">' +
                                '<label>Event Type</label>' +
                                '<select name="event_type" required>' +
                                    '<option value="Authorized"' + ((data.event_type||'')==='Authorized'?' selected':'') + '>Authorized</option>' +
                                    '<option value="Unauthorized"' + ((data.event_type||'')==='Unauthorized'?' selected':'') + '>Unauthorized</option>' +
                                    '<option value="Anomaly Detected"' + ((data.event_type||'')==='Anomaly Detected'?' selected':'') + '>Anomaly Detected</option>' +
                                '</select>' +
                            '</div>' +
                            '<div class="form-group">' +
                                '<label>Authorization Level</label>' +
                                '<select name="authorization_level" id="edit_authorization_level" required>' +
                                    '<option value="Patrolman"' + ((data.authorization_level||'')==='Patrolman'?' selected':'') + '>Patrolman</option>' +
                                    '<option value="Staff Sergeant"' + ((data.authorization_level||'')==='Staff Sergeant'?' selected':'') + '>Staff Sergeant</option>' +
                                    '<option value="Police Corporal"' + ((data.authorization_level||'')==='Police Corporal'?' selected':'') + '>Police Corporal</option>' +
                                    '<option value="Police Lieutenant"' + ((data.authorization_level||'')==='Police Lieutenant'?' selected':'') + '>Police Lieutenant</option>' +
                                    '<option value="IT Police"' + ((data.authorization_level||'')==='IT Police'?' selected':'') + '>IT Police</option>' +
                                    '<option value="Visitor"' + ((data.authorization_level||'')==='Visitor'?' selected':'') + '>Visitor</option>' +
                                '</select>' +
                            '</div>' +
                        '</div>' +

                        '<div class="form-row" id="editPersonnelIdentityRow">' +
                            '<div class="form-group">' +
                                '<label>Name</label>' +
                                '<input type="text" name="name" id="edit_personnel_name" value="' + escapeHtml(data.name||'') + '">' +
                            '</div>' +
                            '<div class="form-group">' +
                                '<label>Badge Number</label>' +
                                '<input type="text" name="badge_number" value="' + escapeHtml(data.badge_number||'') + '">' +
                            '</div>' +
                        '</div>' +

                        uidEditBlock +

                        '<div class="form-group" id="editPersonnelMessageGroup">' +
                            '<label>Message</label>' +
                            '<textarea name="message" id="edit_log_message">' + escapeHtml(data.message||'') + '</textarea>' +
                        '</div>' +

                        '<div id="editVisitorBlock" style="display:' + (isVisitor ? 'block' : 'none') + ';">' +
                            '<div class="panel-head" style="margin: 8px 0 10px;"><h2 style="font-size: 14px;">Visitor Details</h2></div>' +
                            '<div class="form-group"><label>Full Name</label><input type="text" id="edit_visitor_full_name" name="visitor_full_name" value="' + escapeHtml(data.name||'') + '"></div>' +
                            '<div class="form-row">' +
                                '<div class="form-group"><label>Contact No.</label><input type="text" id="edit_visitor_contact_no" name="visitor_contact_no" value="' + escapeHtml(data.visitor_contact_no||'') + '"></div>' +
                                '<div class="form-group"><label>Date of Birth</label><input type="date" id="edit_visitor_date_of_birth" name="visitor_date_of_birth" value="' + escapeHtml(dobVal) + '"></div>' +
                            '</div>' +
                            '<div class="form-group"><label>Address</label><input type="text" id="edit_visitor_address" name="visitor_address" value="' + escapeHtml(data.visitor_address||'') + '"></div>' +
                            '<div class="form-group"><label>Email (Optional)</label><input type="email" id="edit_visitor_email" name="visitor_email" value="' + escapeHtml(data.visitor_email||'') + '"></div>' +
                            '<div class="form-group"><label>Who is visiting to</label><input type="text" name="visitor_visiting_to" value="' + escapeHtml(data.visitor_visiting_to||'') + '"></div>' +
                            '<div class="form-group"><label>Relationship</label><select name="visitor_relationship"><option value="">Select relationship</option>' + relHtml + '</select></div>' +
                            '<div class="form-group"><label for="edit_visitor_id_doc_type">ID document type</label>' +
                                '<select id="edit_visitor_id_doc_type">' +
                                    '<option value="">Select ID typeâ€¦</option>' +
                                    '<option value="drivers_license">Driver\'s License (Philippines)</option>' +
                                    '<option value="passport">Passport</option>' +
                                    '<option value="national_id">National ID / PhilSys</option>' +
                                    '<option value="philhealth">PhilHealth ID</option>' +
                                    '<option value="sss">SSS ID</option>' +
                                    '<option value="hdmf">HDMF (Pag-IBIG) ID</option>' +
                                    '<option value="tin">TIN ID</option>' +
                                    '<option value="umid">UMID</option>' +
                                    '<option value="other_ph">Other Philippine ID</option>' +
                                '</select></div>' +
                            '<div class="form-group"><label for="edit_visitor_proof_id">Replace Proof of Identity (Optional)</label>' +
                                '<div style="display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:6px;">' +
                                    '<input type="file" id="edit_visitor_proof_id" name="visitor_proof_id" accept=".pdf,image/*" style="flex:1;min-width:180px;">' +
                                    '<button type="button" class="btn btn-outline btn-sm" id="editVisitorIdCameraBtn">Use camera</button>' +
                                '</div>' +
                                '<span id="editVisitorCameraAttachStatus" class="muted" style="font-size:12px;display:block;margin-bottom:6px;"></span>' +
                                '<p class="muted" style="font-size:12px;margin-top:4px;line-height:1.5;">' +
                                    '<button type="button" class="btn btn-outline btn-sm" id="editVisitorIdOcrBtn">Fill fields from ID (OCR)</button>' +
                                    '<span id="editVisitorIdOcrStatus" style="display:block;margin-top:8px;"></span>' +
                                    'Select ID type, then attach or capture a photo. PDF is not read for OCR in the browser.' +
                                '</p>' +
                            '</div>' +
                        '</div>' +

                        '<div style="display:flex; gap:8px; margin-top:12px; flex-wrap:wrap;">' +
                            '<button type="submit" class="btn btn-primary"><svg class="btn-ico" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="20 6 9 17 4 12"/></svg> Save Changes</button>' +
                            '<button type="button" class="btn btn-outline" id="cancelEditBtn">Cancel</button>' +
                        '</div>' +
                    '</form>';

                const cancelBtn = document.getElementById('cancelEditBtn');
                if (cancelBtn) cancelBtn.onclick = function () { openPersonnelModal(data); };

                const level = document.getElementById('edit_authorization_level');
                const visitorBlock = document.getElementById('editVisitorBlock');
                const editPersonnelIdentityRow = document.getElementById('editPersonnelIdentityRow');
                const editPersonnelUidGroup = document.getElementById('editPersonnelUidGroup');
                const editPersonnelMessageGroup = document.getElementById('editPersonnelMessageGroup');
                const editPersonnelNameInput = body.querySelector('#editPersonnelIdentityRow input[name="name"]');
                const editPersonnelBadgeInput = body.querySelector('#editPersonnelIdentityRow input[name="badge_number"]');
                const editUidSelect = body.querySelector('#edit_uid_select');
                const editVisitorFullNameInput = document.getElementById('edit_visitor_full_name');
                const editMessageInput = document.getElementById('edit_log_message');
                const editVisitorRelSelect = body.querySelector('select[name="visitor_relationship"]');
                if (level && visitorBlock) {
                    const syncEditView = function () {
                        const isVisitorLevel = level.value === 'Visitor';
                        visitorBlock.style.display = isVisitorLevel ? 'block' : 'none';
                        if (editPersonnelIdentityRow) editPersonnelIdentityRow.style.display = isVisitorLevel ? 'none' : '';
                        if (editPersonnelUidGroup) editPersonnelUidGroup.style.display = '';
                        if (editPersonnelMessageGroup) editPersonnelMessageGroup.style.display = isVisitorLevel ? 'none' : '';
                        if (editPersonnelNameInput) {
                            editPersonnelNameInput.disabled = isVisitorLevel;
                            editPersonnelNameInput.required = !isVisitorLevel;
                        }
                        if (editPersonnelBadgeInput) editPersonnelBadgeInput.disabled = isVisitorLevel;
                        if (editMessageInput) {
                            editMessageInput.required = !isVisitorLevel;
                        }
                        if (editVisitorRelSelect) {
                            editVisitorRelSelect.required = isVisitorLevel;
                        }
                        if (editUidSelect) {
                            for (let i = 0; i < editUidSelect.options.length; i++) {
                                const o = editUidSelect.options[i];
                                if (!o.value) {
                                    o.hidden = false;
                                    o.disabled = false;
                                    continue;
                                }
                                const k = o.getAttribute('data-kind');
                                const ok = isVisitorLevel ? (k === 'visitor') : (k === 'personnel');
                                o.hidden = !ok;
                                o.disabled = !ok;
                            }
                            const sel = editUidSelect.selectedOptions[0];
                            if (sel && sel.disabled) editUidSelect.value = '';
                        }
                        if (editVisitorFullNameInput) editVisitorFullNameInput.required = isVisitorLevel;
                    };
                    level.onchange = syncEditView;
                    syncEditView();
                }
            };
        }

        var sentricellStaff = window.SENTRICELL_STAFF === true || window.SENTRICELL_STAFF === 'true';
        if (!sentricellStaff) {
            var eb2 = document.getElementById('editPersonnelBtn');
            var dl2 = document.getElementById('deletePersonnelLink');
            var cr2 = document.getElementById('cardReturnedBtn');
            if (eb2) eb2.style.display = 'none';
            if (dl2) dl2.style.display = 'none';
            if (cr2) cr2.style.display = 'none';
        }

        modal.style.display = 'block';
}

function closePersonnelModal() {
        const modal = document.getElementById('personnelModal');
        if (modal) modal.style.display = 'none';
        if (window.__logPollPendingReload) {
            window.__logPollPendingReload = false;
            location.reload();
        }
}

function decodePersonnelRow(tr) {
    const b64 = tr.getAttribute('data-personnel-b64') || '';
    if (!b64) return null;
    const json = (window.atob ? window.atob(b64) : b64);
    return JSON.parse(json);
}

function bindPersonnelRowClicks() {
    document.querySelectorAll('tr.row-click[data-personnel-b64]').forEach(function (tr) {
        if (tr.dataset.boundClick === '1') return;
        tr.dataset.boundClick = '1';
        tr.addEventListener('click', function () {
            try {
                const data = decodePersonnelRow(tr);
                if (data) openPersonnelModal(data);
            } catch (e) {
                // If something goes wrong, don't fail silently.
                console.error('Unable to open log details', e);
            }
        });
    });
}
document.querySelectorAll('.filters select').forEach(function (select) {
    select.addEventListener('change', function () { this.form.submit(); });
});

bindPersonnelRowClicks();

(function bindLogBulkSelection() {
    const toolbar = document.getElementById('logBulkToolbar');
    const countEl = document.getElementById('logBulkCount');
    const delBtn = document.getElementById('logBulkDeleteBtn');
    const selectAll = document.getElementById('logSelectAll');
    const table = document.getElementById('monitoringLogTable');
    const form = document.getElementById('bulkLogForm');
    if (!toolbar || !countEl || !table) return;

    function rowChecks() {
        return Array.from(table.querySelectorAll('tbody input.log-row-check[type="checkbox"]'));
    }

    function syncToolbar() {
        const checks = rowChecks();
        const n = checks.filter(function (c) { return c.checked; }).length;
        countEl.textContent = n + ' selected';
        toolbar.hidden = n === 0;
        if (delBtn) delBtn.disabled = n === 0;
        if (!selectAll) return;
        const total = checks.length;
        if (total === 0) {
            selectAll.checked = false;
            selectAll.indeterminate = false;
        } else if (n === 0) {
            selectAll.checked = false;
            selectAll.indeterminate = false;
        } else if (n === total) {
            selectAll.checked = true;
            selectAll.indeterminate = false;
        } else {
            selectAll.checked = false;
            selectAll.indeterminate = true;
        }
    }

    if (selectAll) {
        selectAll.addEventListener('change', function () {
            const on = selectAll.checked;
            rowChecks().forEach(function (c) { c.checked = on; });
            syncToolbar();
        });
    }

    table.addEventListener('change', function (e) {
        const t = e.target;
        if (t && t.classList && t.classList.contains('log-row-check')) {
            syncToolbar();
        }
    });

    if (form) {
        form.addEventListener('submit', function (e) {
            if (rowChecks().filter(function (c) { return c.checked; }).length === 0) {
                e.preventDefault();
            }
        });
    }

    syncToolbar();
})();

const closeX = document.getElementById('closePersonnelModal');
if (closeX) closeX.addEventListener('click', closePersonnelModal);
(function () {
    const m = document.getElementById('personnelModal');
    if (!m) return;
    m.addEventListener('click', function (e) {
        if (e.target === m) closePersonnelModal();
    });
})();

(function initToastFlashes() {
    const flashes = Array.from(document.querySelectorAll('.flash'));
    if (!flashes.length) return;

    const stack = document.createElement('div');
    stack.className = 'toast-stack';
    document.body.appendChild(stack);

    flashes.forEach(function (flash, idx) {
        stack.appendChild(flash);
        const removeAfter = 5000 + (idx * 120);
        window.setTimeout(function () {
            flash.remove();
            if (!stack.querySelector('.flash')) {
                stack.remove();
            }
        }, removeAfter);
    });
})();

window.__logPollPendingReload = false;

function isLogDetailsModalOpen() {
    const modal = document.getElementById('personnelModal');
    if (!modal) return false;
    return window.getComputedStyle(modal).display !== 'none';
}

let lastTimestamp = typeof window.__pollBaseline !== 'undefined' ? window.__pollBaseline : '';
let isRefreshing = false;
setInterval(function () {
    if (isRefreshing || !lastTimestamp) return;
    isRefreshing = true;
    fetch('check_new_events.php?last_timestamp=' + encodeURIComponent(lastTimestamp))
        .then(function (response) { return response.json(); })
        .then(function (data) {
            isRefreshing = false;
            if (!data.success) return;
            const hasNew = data.count > 0;
            if (hasNew && isLogDetailsModalOpen()) {
                window.__logPollPendingReload = true;
                return;
            }
            if (data.latest_timestamp) {
                lastTimestamp = data.latest_timestamp;
            }
            if (hasNew) {
                location.reload();
            }
        })
        .catch(function () { isRefreshing = false; });
}, 3000);
