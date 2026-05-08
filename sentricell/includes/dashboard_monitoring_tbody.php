<?php
/**
 * Monitoring log table body rows (dashboard). Expects $events, $rfid_uid_to_tag_code,
 * $visitor_card_hold_active, $visitor_card_hold_pending, $visitor_card_peer_stamps.
 */
declare(strict_types=1);
if (empty($events)): ?>
                                <tr><td colspan="7">No personnel logs found.</td></tr>
<?php else: foreach ($events as $event):
                                    $ev_uid = $event['uid'] ?? '';
                                    $uk = '';
                                    if ($ev_uid !== null && $ev_uid !== '') {
                                        $uk = sentricell_normalize_rfid_uid((string) $ev_uid);
                                    }
                                    $event_for_dom = $event;
                                    $event_for_dom['_auth_level_stored'] = trim((string) ($event['authorization_level'] ?? ''));
                                    $auth_display = sentricell_infer_auth_level_for_display($event['authorization_level'] ?? null, $ev_uid !== null ? (string) $ev_uid : null, $rfid_uid_to_tag_code);
                                    if ($event_for_dom['_auth_level_stored'] === '' && $auth_display !== '--' && $auth_display !== 'N/A') {
                                        $event_for_dom['authorization_level'] = $auth_display;
                                    }
                                ?>
                                <tr class="row-click" data-personnel-b64="<?= htmlspecialchars(base64_encode(sentricell_json_encode_event_row_for_dom($event_for_dom)), ENT_QUOTES, 'UTF-8') ?>">
                                    <?php
                                    $display_rfid = 'N/A';
                                    $badge_slot = (!empty($event['badge_number']) && preg_match('/^(VIS|PER)-/i', (string) $event['badge_number']))
                                        ? strtoupper(preg_replace('/[^A-Z0-9\-]/', '', (string) $event['badge_number']))
                                        : '';
                                    if ($ev_uid !== null && $ev_uid !== '') {
                                        if ($uk !== '' && isset($rfid_uid_to_tag_code[$uk])) {
                                            $display_rfid = $rfid_uid_to_tag_code[$uk];
                                        } elseif ($badge_slot !== '') {
                                            $display_rfid = $badge_slot;
                                        } else {
                                            $display_rfid = (string) $ev_uid;
                                        }
                                    } elseif ($badge_slot !== '') {
                                        $display_rfid = $badge_slot;
                                    }
                                    $rfid_title = ($uk !== '') ? ('EPC UID: ' . $uk) : '';
                                    ?>
                                    <td<?= $rfid_title !== '' ? ' title="' . htmlspecialchars($rfid_title, ENT_QUOTES, 'UTF-8') . '"' : '' ?>><?= htmlspecialchars($display_rfid) ?></td>
                                    <td><?= htmlspecialchars(date('M d, Y h:i:s A', strtotime($event['timestamp']))) ?></td>
                                    <?php $io_disp = sentricell_display_in_out_for_log($event); ?>
                                    <td><?= sentricell_monitoring_io_badge_html($io_disp) ?></td>
                                    <td><?= sentricell_monitoring_type_badge_html((string) ($event['event_type'] ?? '')) ?></td>
                                    <td><?php
                                        $auth_cell = trim((string) $auth_display);
                                        echo htmlspecialchars($auth_cell !== '' && strcasecmp($auth_cell, 'N/A') !== 0 ? $auth_cell : '--');
                                    ?></td>
                                    <td class="card-status-cell"><?php
                                        $peer_ret = sentricell_visitor_row_has_peer_return_stamp($event, $visitor_card_peer_stamps);
                                        $card_st = sentricell_visitor_card_status_label(
                                            $auth_display,
                                            $uk,
                                            $visitor_card_hold_active,
                                            $visitor_card_hold_pending,
                                            isset($event['visitor_card_returned_at']) ? (string) $event['visitor_card_returned_at'] : null,
                                            $peer_ret
                                        );
                                        if ($card_st === 'Returned' || $card_st === 'Not returned') {
                                            echo sentricell_monitoring_card_status_badge_html($card_st);
                                        } else {
                                            echo '--';
                                        }
                                    ?></td>
                                    <td><?php
                                        $name_cell = trim((string) ($event['name'] ?? ''));
                                        echo htmlspecialchars(($name_cell !== '' && strcasecmp($name_cell, 'Unknown') !== 0) ? $name_cell : '--');
                                    ?></td>
                                </tr>
<?php endforeach; endif; ?>
