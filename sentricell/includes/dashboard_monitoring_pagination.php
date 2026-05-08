<?php
/** Pagination for dashboard monitoring table. Expects $search, $filter_event_type, $filter_auth_level, $page, $total_pages. */
declare(strict_types=1);
if ($total_pages > 1):
    $dash_log_params = [
        'search' => $search,
        'filter_event_type' => $filter_event_type,
        'filter_auth_level' => $filter_auth_level,
    ];
    $prev_page = max(1, $page - 1);
    $next_page = min($total_pages, $page + 1);
    $prev_url = 'dashboard.php?' . http_build_query(array_merge($dash_log_params, ['page' => $prev_page])) . '#recent-events';
    $next_url = 'dashboard.php?' . http_build_query(array_merge($dash_log_params, ['page' => $next_page])) . '#recent-events';
?>
                    <div style="display:flex; gap:8px; justify-content:flex-end; margin-top:10px;">
                        <a class="btn btn-outline" href="<?= htmlspecialchars($prev_url) ?>" <?= $page <= 1 ? 'style="pointer-events:none; opacity:.5;"' : '' ?> aria-label="Previous page"><svg class="btn-ico" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="15 18 9 12 15 6"/></svg> Prev</a>
                        <span class="muted" style="align-self:center;">Page <?= (int) $page ?> of <?= (int) $total_pages ?></span>
                        <a class="btn btn-outline" href="<?= htmlspecialchars($next_url) ?>" <?= $page >= $total_pages ? 'style="pointer-events:none; opacity:.5;"' : '' ?> aria-label="Next page">Next <svg class="btn-ico" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="9 18 15 12 9 6"/></svg></a>
                    </div>
<?php endif; ?>
