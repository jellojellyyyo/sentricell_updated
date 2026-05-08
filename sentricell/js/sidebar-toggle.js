(function () {
    var KEY = 'sentricell_sidebar_collapsed';
    var layout = document.querySelector('.app-layout');
    if (!layout) return;
    var aside = layout.querySelector('.sidebar');
    if (!aside) return;
    var btn = aside.querySelector('.sidebar-toggle');

    function setCollapsed(collapsed) {
        layout.classList.toggle('app-layout--sidebar-collapsed', collapsed);
        if (btn) {
            btn.setAttribute('aria-expanded', collapsed ? 'false' : 'true');
            btn.title = collapsed ? 'Expand sidebar' : 'Collapse sidebar';
        }
    }

    try {
        if (localStorage.getItem(KEY) === '1') {
            setCollapsed(true);
        }
    } catch (e) { /* ignore */ }

    if (btn) {
        btn.addEventListener('click', function () {
            var next = !layout.classList.contains('app-layout--sidebar-collapsed');
            setCollapsed(next);
            try {
                localStorage.setItem(KEY, next ? '1' : '0');
            } catch (e) { /* ignore */ }
        });
    }
})();
