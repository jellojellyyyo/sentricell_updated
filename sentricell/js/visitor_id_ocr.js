/**
 * Auto-fill visitor fields from ID image (Tesseract.js).
 * Document type drives field extraction rules (LTO license, passport, etc.).
 */
(function () {
    function pad2(n) {
        return String(n).padStart(2, '0');
    }

    function normalizeSpaces(s) {
        return String(s || '').replace(/\s+/g, ' ').trim();
    }

    function extractEmail(t) {
        var em = t.match(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/);
        return em ? em[0] : '';
    }

    /**
     * Philippine mobile only — avoids LTO license numbers (e.g. N64-24-009816).
     */
    function extractPhMobileOnly(t) {
        var patterns = [
            /\+63\s*9\d{2}\s*\d{3}\s*\d{4}/,
            /\+639\d{9}/,
            /\b09\d{9}\b/,
            /\b09\d{2}\s+\d{3}\s+\d{4}\b/,
            /\b09\d{2}-\d{3}-\d{4}\b/
        ];
        for (var i = 0; i < patterns.length; i++) {
            var m = t.match(patterns[i]);
            if (m) return normalizeSpaces(m[0]);
        }
        return '';
    }

    function looksLikeAddressLine(line) {
        return /\b(B\d+|L\d+|LOT|BLK|BRGY|BARANGAY|NCR|DISTRICT|\(2ND|\(2nd|CITY|STREET|ST\.?\s|AVE\.?\s|RIZAL|TAGUIG|QUEZON|MANILA|CEBU|DAVAO|PROVINCE|PHILIPPINES|^\d{1,5}\s+[A-Z])/i.test(
            line
        );
    }

    function looksLikeHeaderLine(line) {
        return /^(REPUBLIC|DEPARTMENT|LAND\s|TRANSPORTATION|DRIVER|LICENSE|PASSPORT|PHILIPPINES|IDENTIFICATION|UMID|PHILSYS|PHILHEALTH|SSS|PAG-IBIG|HDMF|TIN|VALID|CARD|NATIONAL\s+ID)/i.test(
            line
        );
    }

    /**
     * OCR often merges the next row (Sex, Date of Birth…) into the name line — cut at field labels.
     */
    function cleanLtoFullName(s) {
        if (!s) return '';
        var cut = s.split(
            /\s+(?:Sex|S\/?\s*N|Date|Birtt|Birth|Birt|Nat\.?|Nationality|Wt\.?|Weight|Hgt\.?|Height|Addr\.?|Address|License|Lic\.?|Exp\.?|Expiration|Agency|Eyes|Blood|PHL|Conditions|Valid|Signature|DL\s*Codes?)/i
        )[0];
        cut = cut.replace(/\s+(?:of|the)\s*$/i, '').trim();
        cut = cut.replace(/\s+(?:W\s*t|W\.?\s*t\.?)$/i, '').trim();
        if (/,\s*.+/.test(cut)) {
            cut = cut.replace(/\s+[A-Z]\s*$/, '').trim();
        }
        return normalizeSpaces(cut);
    }

    /** LTO-style: SURNAME, FIRST MIDDLE — tight tail so "Sex" is not captured as part of name */
    function extractLtoName(t) {
        var m = t.match(
            /(?:last\s*name|first\s*name|middle\s*name)[^\n]*(?:\n[^\n]{0,50}){0,3}\n\s*([A-Z][A-Z0-9\s,.'-]{4,85})/im
        );
        if (m) {
            var c = cleanLtoFullName(normalizeSpaces(m[1]));
            if (/,/.test(c) && !looksLikeAddressLine(c) && c.length >= 8) return c;
        }
        m = t.match(
            /\b([A-Z][A-Z'`-]{2,},\s*[A-Z](?:[A-Za-z.'-]+)?(?:\s+[A-Z](?:[A-Za-z.'-]+)?){0,2})(?=\s+(?:Sex|Date|Birtt|Birth|Nat|Wt|Hgt|PHL|M\b|F\b|Address|License|Exp)|\s*$)/i
        );
        if (m) {
            var c2 = cleanLtoFullName(normalizeSpaces(m[1]));
            if (looksLikeHeaderLine(c2) || looksLikeAddressLine(c2)) return '';
            if (c2.length >= 8 && c2.length <= 90 && /,/.test(c2)) return c2;
        }
        m = t.match(/\b([A-Z][A-Z'`-]{2,},\s*[A-Z][A-Za-z\s.'-]{2,25})\b/);
        if (m) {
            var c3 = cleanLtoFullName(normalizeSpaces(m[1]));
            if (!looksLikeHeaderLine(c3) && !looksLikeAddressLine(c3) && c3.length >= 8 && /,/.test(c3)) return c3;
        }
        var lines = t.split('\n').map(function (l) {
            return l.trim();
        }).filter(Boolean);
        for (var i = 0; i < lines.length; i++) {
            var line = lines[i];
            if (line.length < 8 || line.length > 120) continue;
            if (!/,/.test(line)) continue;
            if (looksLikeAddressLine(line) || looksLikeHeaderLine(line)) continue;
            if ((line.match(/\d/g) || []).length > 2) continue;
            if (/^[A-Z][A-Z0-9\s,.'-]+$/.test(line) && /[A-Z]{3,}/.test(line)) return cleanLtoFullName(normalizeSpaces(line));
        }
        return '';
    }

    /** Passport-style: Surname / Given names */
    function extractPassportName(t) {
        var m = t.match(/(?:surname|family\s*name)[:\s#]+([^\n]+)/i);
        if (m) {
            var s = normalizeSpaces(m[1]);
            if (s.length >= 2 && s.length < 80) {
                var m2 = t.match(/(?:given\s*names?|first\s*names?)[:\s#]+([^\n]+)/i);
                if (m2) return normalizeSpaces(s + ' ' + m2[1]);
                return s;
            }
        }
        m = t.match(/(?:name|nom)[:\s#]+([^\n]+)/i);
        if (m) {
            var n = normalizeSpaces(m[1]);
            if (n.length >= 3 && n.length < 100) return n;
        }
        return extractLtoName(t);
    }

    function extractDobLto(t) {
        var y;
        var birthLabel =
            /(?:date\s*of\s*bir(?:th|tt|t|thd)|d\.?\s*o\.?\s*b\.?|birth\s*day|birth\s*date|born)(?![^\n]{0,20}exp)/i;
        var m = t.match(
            new RegExp(
                birthLabel.source + String.raw`[^\d]{0,50}(\d{4})\s*[\/\-.]\s*(\d{1,2})\s*[\/\-.]\s*(\d{1,2})`,
                'i'
            )
        );
        if (m) {
            y = parseInt(m[1], 10);
            if (y >= 1920 && y <= new Date().getFullYear()) {
                return m[1] + '-' + pad2(parseInt(m[2], 10)) + '-' + pad2(parseInt(m[3], 10));
            }
        }
        m = t.match(
            new RegExp(
                birthLabel.source + String.raw`[^\n]*\n\s*(\d{4})\s*[\/\-.]\s*(\d{1,2})\s*[\/\-.]\s*(\d{1,2})`,
                'i'
            )
        );
        if (m) {
            y = parseInt(m[1], 10);
            if (y >= 1920 && y <= new Date().getFullYear()) {
                return m[1] + '-' + pad2(parseInt(m[2], 10)) + '-' + pad2(parseInt(m[3], 10));
            }
        }
        m = t.match(
            new RegExp(
                birthLabel.source + String.raw`[:\s#]*(\d{1,2})\s*[\/\-.]\s*(\d{1,2})\s*[\/\-.]\s*((?:19|20)\d{2}|\d{2})\b`,
                'i'
            )
        );
        if (m) {
            var yy = m[3].length === 2 ? (parseInt(m[3], 10) > 30 ? '19' + m[3] : '20' + m[3]) : m[3];
            return yy + '-' + pad2(parseInt(m[1], 10)) + '-' + pad2(parseInt(m[2], 10));
        }
        return '';
    }

    /**
     * LTO cards show DOB and expiration as YYYY/MM/DD — pick a date that looks like birth (not 2025+ expiry).
     */
    function extractDobLtoHeuristic(t) {
        var re = /\b(19\d{2}|20[0-1]\d)\s*[\/\-.]\s*(\d{1,2})\s*[\/\-.]\s*(\d{1,2})\b/g;
        var best = '';
        var bestY = 9999;
        var m;
        while ((m = re.exec(t)) !== null) {
            var y = parseInt(m[1], 10);
            if (y >= 1940 && y <= 2015) {
                var ds = m[1] + '-' + pad2(parseInt(m[2], 10)) + '-' + pad2(parseInt(m[3], 10));
                if (y < bestY) {
                    bestY = y;
                    best = ds;
                }
            }
        }
        return best;
    }

    function extractDobGeneric(t) {
        var d = extractDobLto(t);
        if (d) return d;
        var iso = t.match(/\b(19|20)\d{2}-(0?[1-9]|1[0-2])-(0?[1-9]|[12]\d|3[01])\b/);
        if (iso) {
            var p2 = iso[0].split('-');
            return p2[0] + '-' + pad2(parseInt(p2[1], 10)) + '-' + pad2(parseInt(p2[2], 10));
        }
        var us = t.match(/\b(0?[1-9]|1[0-2])[\/\-](0?[1-9]|[12]\d|3[01])[\/\-]((?:19|20)\d{2})\b/);
        if (us) return us[3] + '-' + pad2(parseInt(us[1], 10)) + '-' + pad2(parseInt(us[2], 10));
        var us2 = t.match(/\b(0?[1-9]|[12]\d|3[01])[\/\-](0?[1-9]|1[0-2])[\/\-]((?:19|20)\d{2})\b/);
        if (us2) return us2[3] + '-' + pad2(parseInt(us2[2], 10)) + '-' + pad2(parseInt(us2[1], 10));
        return '';
    }

    function extractAddressLto(t) {
        var m = t.match(
            /(?:^|\n)\s*(?:address|addr\.?|permanent\s*address)[:\s#]*([^\n]+(?:\n(?![A-Z]{2,}\s*[:\#])[^\n]+){0,4})/im
        );
        if (m) {
            var av = normalizeSpaces(m[1].replace(/\n/g, ', '));
            if (av.length >= 10 && av.length <= 220) return av;
        }
        return '';
    }

    function extractAddressGeneric(t) {
        var a = extractAddressLto(t);
        if (a) return a;
        var guess = t.match(/\d{1,5}\s+[A-Za-z0-9.\s,'#()-]{15,120}(?:CITY|NCR|DISTRICT|BRGY|BARANGAY|PHILIPPINES)/i);
        if (guess) return normalizeSpaces(guess[0]);
        return '';
    }

    function parseDriversLicensePh(t) {
        var result = {
            fullName: extractLtoName(t),
            contact: extractPhMobileOnly(t),
            dob: extractDobLto(t),
            address: extractAddressLto(t),
            email: extractEmail(t)
        };
        if (!result.dob) result.dob = extractDobLtoHeuristic(t);
        if (!result.dob) result.dob = extractDobGeneric(t);
        if (!result.address) result.address = extractAddressGeneric(t);
        return result;
    }

    function parsePassport(t) {
        var result = {
            fullName: extractPassportName(t),
            contact: extractPhMobileOnly(t),
            dob: extractDobGeneric(t),
            address: extractAddressGeneric(t),
            email: extractEmail(t)
        };
        return result;
    }

    function parseGenericPhId(t) {
        var result = {
            fullName: '',
            contact: extractPhMobileOnly(t),
            dob: extractDobGeneric(t),
            address: extractAddressGeneric(t),
            email: extractEmail(t)
        };
        var nameLabeled = t.match(
            /(?:^|\n)\s*(?:name|full\s*name|member\s*name|complete\s*name|apelyido|pangalan)[:\s#]*([^\n]+)/im
        );
        if (nameLabeled) {
            var nv = normalizeSpaces(nameLabeled[1]);
            if (nv.length >= 2 && nv.length <= 120 && !/^[\d\s\-\/]+$/.test(nv)) result.fullName = nv;
        }
        if (!result.fullName) result.fullName = extractLtoName(t);
        if (!result.fullName) result.fullName = extractPassportName(t);
        return result;
    }

    function parseVisitorFields(text, docType) {
        var t = text.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
        switch (docType) {
            case 'drivers_license':
                return parseDriversLicensePh(t);
            case 'passport':
                return parsePassport(t);
            case 'national_id':
            case 'philhealth':
            case 'sss':
            case 'hdmf':
            case 'tin':
            case 'umid':
            case 'other_ph':
            default:
                return parseGenericPhId(t);
        }
    }

    function loadTesseractScript() {
        return new Promise(function (resolve, reject) {
            if (typeof Tesseract !== 'undefined') {
                resolve();
                return;
            }
            var s = document.createElement('script');
            s.src = 'https://cdn.jsdelivr.net/npm/tesseract.js@5.0.4/dist/tesseract.min.js';
            s.async = true;
            s.onload = function () {
                resolve();
            };
            s.onerror = function () {
                reject(new Error('Could not load OCR engine.'));
            };
            document.head.appendChild(s);
        });
    }

    var FIELD_IDS_LOG = {
        fullName: 'visitor_full_name',
        contact: 'visitor_contact_no',
        dob: 'visitor_date_of_birth',
        address: 'visitor_address',
        email: 'visitor_email'
    };

    var FIELD_IDS_EDIT = {
        fullName: 'edit_visitor_full_name',
        contact: 'edit_visitor_contact_no',
        dob: 'edit_visitor_date_of_birth',
        address: 'edit_visitor_address',
        email: 'edit_visitor_email'
    };

    function applyToForm(parsed, fillEmptyOnly, fieldIdMap) {
        if (fillEmptyOnly === undefined) fillEmptyOnly = true;
        if (!fieldIdMap) fieldIdMap = FIELD_IDS_LOG;
        var keys = ['fullName', 'contact', 'dob', 'address', 'email'];
        var filled = [];
        for (var i = 0; i < keys.length; i++) {
            var key = keys[i];
            var elId = fieldIdMap[key];
            if (!elId) continue;
            var el = document.getElementById(elId);
            if (!el || !parsed[key]) continue;
            if (fillEmptyOnly && el.value && String(el.value).trim() !== '') continue;
            el.value = parsed[key];
            filled.push(key);
        }
        return filled;
    }

    function runVisitorOcr(config) {
        var btn = config.btn;
        var input = config.fileInput;
        var status = config.statusEl;
        var docTypeEl = config.docTypeEl;
        var fieldIdMap = config.fieldIdMap || FIELD_IDS_LOG;

        function setStatus(msg, isErr) {
            if (!status) return;
            status.textContent = msg || '';
            status.style.color = isErr ? 'var(--alert, #b91c1c)' : 'var(--text-muted, #64748b)';
        }

        var docType = docTypeEl && docTypeEl.value;
        if (!docType) {
            setStatus('Select the ID document type first — extraction uses it to find the right fields.', true);
            return;
        }

        var file = input.files && input.files[0];
        if (!file) {
            setStatus('Choose an ID file or use the camera first.', true);
            return;
        }
        if (file.type === 'application/pdf') {
            setStatus('Auto-fill needs a photo or scan (JPG, PNG, WEBP). PDF is not read in the browser here.', true);
            return;
        }
        if (!file.type || file.type.indexOf('image/') !== 0) {
            setStatus('Use an image file of the ID.', true);
            return;
        }

        btn.disabled = true;
        setStatus('Loading OCR…');

        loadTesseractScript()
            .then(function () {
                setStatus('Reading ID (may take 10–30s)…');
                return Tesseract.createWorker('eng', 1, {
                    logger: function (m) {
                        if (m.status === 'recognizing text' && status) {
                            var pct = typeof m.progress === 'number' ? Math.round(100 * m.progress) : 0;
                            status.textContent = 'Reading ID… ' + pct + '%';
                        }
                    }
                });
            })
            .then(function (worker) {
                return worker.recognize(file).then(
                    function (res) {
                        var ocrText = res && res.data && res.data.text ? res.data.text : '';
                        return worker.terminate().then(function () {
                            return ocrText;
                        });
                    },
                    function (e) {
                        return worker.terminate().then(function () {
                            throw e;
                        });
                    }
                );
            })
            .then(function (text) {
                if (!text || text.trim().length < 8) {
                    setStatus('Could not read enough text. Try a sharper, brighter photo.', true);
                    return;
                }
                var parsed = parseVisitorFields(text, docType);
                var filled = applyToForm(parsed, true, fieldIdMap);
                if (filled.length === 0) {
                    setStatus('No empty fields matched. Check the ID photo or fill manually.', true);
                    return;
                }
                var labels = {
                    fullName: 'full name',
                    contact: 'contact no.',
                    dob: 'date of birth',
                    address: 'address',
                    email: 'email'
                };
                var parts = filled.map(function (k) {
                    return labels[k] || k;
                });
                var note =
                    docType === 'drivers_license' && !parsed.contact
                        ? " Driver's licenses usually have no mobile number — add contact manually."
                        : '';
                setStatus('Filled: ' + parts.join(', ') + '. Please verify before saving.' + note);
            })
            .catch(function (err) {
                setStatus(err.message || 'OCR failed.', true);
            })
            .then(function () {
                btn.disabled = false;
            });
    }

    function init() {
        var btn = document.getElementById('visitorIdOcrBtn');
        var input = document.getElementById('visitor_proof_id');
        var status = document.getElementById('visitorIdOcrStatus');
        var docTypeEl = document.getElementById('visitor_id_doc_type');
        if (!btn || !input) return;

        btn.addEventListener('click', function () {
            runVisitorOcr({
                btn: btn,
                fileInput: input,
                statusEl: status,
                docTypeEl: docTypeEl,
                fieldIdMap: FIELD_IDS_LOG
            });
        });

        document.body.addEventListener('click', function (e) {
            var t = e.target && e.target.closest && e.target.closest('#editVisitorIdOcrBtn');
            if (!t) return;
            e.preventDefault();
            var b = document.getElementById('editVisitorIdOcrBtn');
            var inp = document.getElementById('edit_visitor_proof_id');
            var st = document.getElementById('editVisitorIdOcrStatus');
            var doc = document.getElementById('edit_visitor_id_doc_type');
            if (!b || !inp) return;
            runVisitorOcr({
                btn: b,
                fileInput: inp,
                statusEl: st,
                docTypeEl: doc,
                fieldIdMap: FIELD_IDS_EDIT
            });
        });
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();
