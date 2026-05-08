/**
 * Capture visitor ID from camera: requires ID type first, optional image quality hints.
 */
(function () {
    var stream = null;
    var pendingCanvas = null;
    /** 'log' = Log Security Event form; 'edit' = Log Details edit modal */
    var cameraContext = 'log';

    function getTargetIds() {
        if (cameraContext === 'edit') {
            return {
                fileInput: 'edit_visitor_proof_id',
                docSelect: 'edit_visitor_id_doc_type',
                attachStatus: 'editVisitorCameraAttachStatus'
            };
        }
        return {
            fileInput: 'visitor_proof_id',
            docSelect: 'visitor_id_doc_type',
            attachStatus: 'visitorCameraAttachStatus'
        };
    }

    function getDocTypeSelect() {
        return document.getElementById(getTargetIds().docSelect);
    }

    function getSelectedDocTypeLabel() {
        var sel = getDocTypeSelect();
        if (!sel || !sel.value) return '';
        var opt = sel.options[sel.selectedIndex];
        return opt ? opt.text.replace(/\s+/g, ' ').trim() : '';
    }

    function requireDocTypeForCamera() {
        var ids = getTargetIds();
        var sel = document.getElementById(ids.docSelect);
        if (!sel || !sel.value) {
            var status = document.getElementById(ids.attachStatus);
            if (status) {
                status.textContent = 'Select an ID document type before using the camera.';
                status.style.color = 'var(--alert, #b91c1c)';
            } else {
                alert('Select the ID document type first (e.g. Driver\'s License).');
            }
            return false;
        }
        return true;
    }

    function stopCamera() {
        if (stream) {
            stream.getTracks().forEach(function (t) {
                t.stop();
            });
            stream = null;
        }
    }

    /**
     * Brightness, contrast (std dev), Laplacian variance (blur proxy) on downscaled grayscale.
     */
    function analyzeCanvasQuality(sourceCanvas) {
        var maxW = 400;
        var w = sourceCanvas.width;
        var h = sourceCanvas.height;
        if (w < 8 || h < 8) {
            return { ok: false, issues: ['Image is too small to judge.'], mean: 0, std: 0, lapVar: 0 };
        }
        var scale = Math.min(1, maxW / w);
        var tw = Math.max(8, Math.floor(w * scale));
        var th = Math.max(8, Math.floor(h * scale));

        var c = document.createElement('canvas');
        c.width = tw;
        c.height = th;
        var ctx = c.getContext('2d');
        ctx.drawImage(sourceCanvas, 0, 0, tw, th);
        var imgData = ctx.getImageData(0, 0, tw, th);
        var d = imgData.data;
        var len = tw * th;
        var gray = new Float32Array(len);
        var i;
        var p;
        var r;
        var g;
        var b;
        for (i = 0; i < len; i++) {
            p = i * 4;
            r = d[p];
            g = d[p + 1];
            b = d[p + 2];
            gray[i] = 0.299 * r + 0.587 * g + 0.114 * b;
        }

        var sum = 0;
        for (i = 0; i < len; i++) sum += gray[i];
        var mean = sum / len;

        var sumSq = 0;
        for (i = 0; i < len; i++) {
            var diff = gray[i] - mean;
            sumSq += diff * diff;
        }
        var std = Math.sqrt(sumSq / len);

        var lapSum = 0;
        var lapSumSq = 0;
        var lapN = 0;
        var y;
        var x;
        var idx;
        var lap;
        for (y = 1; y < th - 1; y++) {
            for (x = 1; x < tw - 1; x++) {
                idx = y * tw + x;
                lap = -gray[idx - tw] - gray[idx - 1] + 4 * gray[idx] - gray[idx + 1] - gray[idx + tw];
                lapSum += lap;
                lapSumSq += lap * lap;
                lapN++;
            }
        }
        var lapMean = lapSum / lapN;
        var lapVar = lapSumSq / lapN - lapMean * lapMean;

        var issues = [];
        if (mean < 48) issues.push('Image looks too dark — use more light or aim at a brighter area.');
        if (mean > 220) issues.push('Image looks too bright or washed out — reduce glare or move out of direct sun.');
        if (std < 13) issues.push('Very low contrast — the ID may be hard to read.');
        if (lapVar < 110) issues.push('Image looks soft or blurry — hold the phone steadier, move a bit closer, and tap to focus.');

        return {
            ok: issues.length === 0,
            mean: mean,
            std: std,
            lapVar: lapVar,
            issues: issues
        };
    }

    function resetQualityReviewUI() {
        var wrap = document.getElementById('visitorCameraQualityWrap');
        var controls = document.getElementById('visitorCameraControls');
        var liveHint = document.getElementById('visitorCameraLiveHint');
        var video = document.getElementById('visitorCameraVideo');
        if (wrap) wrap.style.display = 'none';
        if (controls) controls.style.display = 'flex';
        if (liveHint) liveHint.style.display = 'block';
        if (video) video.style.display = 'block';
        pendingCanvas = null;
    }

    function showQualityReview(q) {
        var wrap = document.getElementById('visitorCameraQualityWrap');
        var text = document.getElementById('visitorCameraQualityText');
        var controls = document.getElementById('visitorCameraControls');
        var liveHint = document.getElementById('visitorCameraLiveHint');
        if (!wrap || !text) return;

        var detail =
            'Brightness: ~' +
            Math.round(q.mean) +
            ' · Sharpness score: ' +
            Math.round(q.lapVar) +
            ' (higher is usually sharper). ';
        var body = detail + '\n\n';
        if (q.issues.length) {
            body += q.issues.map(function (s) {
                return '• ' + s;
            }).join('\n');
        }
        text.textContent = body;
        text.style.whiteSpace = 'pre-wrap';

        wrap.style.display = 'block';
        if (controls) controls.style.display = 'none';
        if (liveHint) liveHint.style.display = 'none';
    }

    function commitCanvasToFile(canvas, qualityNote) {
        var ids = getTargetIds();
        var input = document.getElementById(ids.fileInput);
        if (!input) return;

        canvas.toBlob(
            function (blob) {
                if (!blob) {
                    alert('Could not create image. Try again.');
                    resetQualityReviewUI();
                    return;
                }
                var name = 'id-capture-' + Date.now() + '.jpg';
                var file = new File([blob], name, { type: 'image/jpeg', lastModified: Date.now() });
                try {
                    var dt = new DataTransfer();
                    dt.items.add(file);
                    input.files = dt.files;
                    input.dispatchEvent(new Event('change', { bubbles: true }));
                } catch (e) {
                    alert('Could not attach photo. Your browser may not support this.');
                    resetQualityReviewUI();
                    return;
                }
                closeCameraModal();
                var status = document.getElementById(ids.attachStatus);
                if (status) {
                    var line = 'Attached: ' + name + ' (JPEG from camera)';
                    if (qualityNote) line += ' — ' + qualityNote;
                    status.textContent = line;
                    if (qualityNote && qualityNote.indexOf('warnings') !== -1) {
                        status.style.color = 'var(--warning, #d97706)';
                    } else if (qualityNote && qualityNote.indexOf('passed') !== -1) {
                        status.style.color = 'var(--success, #16a34a)';
                    } else {
                        status.style.color = '';
                    }
                }
            },
            'image/jpeg',
            0.92
        );
    }

    function openCameraModal() {
        if (!requireDocTypeForCamera()) return;

        var modal = document.getElementById('visitorCameraModal');
        var video = document.getElementById('visitorCameraVideo');
        var hint = document.getElementById('visitorCameraDocHint');
        if (!modal || !video) return;

        var label = getSelectedDocTypeLabel();
        if (hint) {
            hint.textContent = 'Capturing: ' + label + '. Match this to the physical ID you photograph.';
        }

        resetQualityReviewUI();

        if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
            alert('Camera is not available in this browser. Use Choose File or try Chrome or Edge, and allow camera access.');
            return;
        }

        modal.style.display = 'block';
        video.setAttribute('playsinline', '');
        video.setAttribute('playsInline', '');
        video.muted = true;

        var constraints = {
            audio: false,
            video: { facingMode: { ideal: 'environment' }, width: { ideal: 1920 }, height: { ideal: 1080 } }
        };

        navigator.mediaDevices
            .getUserMedia(constraints)
            .then(function (s) {
                stream = s;
                video.srcObject = s;
                return video.play();
            })
            .catch(function () {
                return navigator.mediaDevices.getUserMedia({ audio: false, video: true }).then(function (s) {
                    stream = s;
                    video.srcObject = s;
                    return video.play();
                });
            })
            .catch(function () {
                stopCamera();
                modal.style.display = 'none';
                alert('Could not start the camera. Check permissions and that no other app is using it.');
            });
    }

    function closeCameraModal() {
        var modal = document.getElementById('visitorCameraModal');
        var video = document.getElementById('visitorCameraVideo');
        stopCamera();
        if (video) {
            video.srcObject = null;
        }
        if (modal) modal.style.display = 'none';
        resetQualityReviewUI();
    }

    function captureFrame() {
        var video = document.getElementById('visitorCameraVideo');
        var canvas = document.getElementById('visitorCameraCanvas');
        if (!video || !canvas) return;

        var w = video.videoWidth;
        var h = video.videoHeight;
        if (!w || !h) {
            alert('Camera is not ready yet. Wait a moment and try again.');
            return;
        }

        canvas.width = w;
        canvas.height = h;
        var ctx = canvas.getContext('2d');
        ctx.drawImage(video, 0, 0, w, h);

        pendingCanvas = canvas;
        var q = analyzeCanvasQuality(canvas);

        if (q.ok) {
            commitCanvasToFile(canvas, 'quality check passed (bright / sharp enough to read)');
            return;
        }

        showQualityReview(q);
    }

    function init() {
        var openBtn = document.getElementById('visitorIdCameraBtn');
        var captureBtn = document.getElementById('visitorCameraCaptureBtn');
        var cancelBtn = document.getElementById('visitorCameraCancelBtn');
        var closeX = document.getElementById('closeVisitorCamera');
        var modal = document.getElementById('visitorCameraModal');
        var retakeBtn = document.getElementById('visitorCameraRetakeBtn');
        var useAnywayBtn = document.getElementById('visitorCameraUseAnywayBtn');

        if (openBtn) {
            openBtn.addEventListener('click', function () {
                cameraContext = 'log';
                openCameraModal();
            });
        }
        document.body.addEventListener('click', function (e) {
            var el = e.target && e.target.closest && e.target.closest('#editVisitorIdCameraBtn');
            if (!el) return;
            e.preventDefault();
            cameraContext = 'edit';
            openCameraModal();
        });
        if (captureBtn) captureBtn.addEventListener('click', captureFrame);
        if (cancelBtn) cancelBtn.addEventListener('click', closeCameraModal);
        if (closeX) closeX.addEventListener('click', closeCameraModal);
        if (modal) {
            modal.addEventListener('click', function (e) {
                if (e.target === modal) closeCameraModal();
            });
        }
        if (retakeBtn) {
            retakeBtn.addEventListener('click', function () {
                resetQualityReviewUI();
            });
        }
        if (useAnywayBtn) {
            useAnywayBtn.addEventListener('click', function () {
                if (pendingCanvas) {
                    commitCanvasToFile(pendingCanvas, 'used despite quality warnings — OCR may be poor');
                }
            });
        }
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();
