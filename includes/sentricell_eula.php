<?php

/**
 * @deprecated File name kept for includes. Consent logic lives in sentricell_consent.php.
 */
require_once __DIR__ . '/sentricell_consent.php';

function sentricell_eula_token(): string
{
    return sentricell_consent_token();
}

function sentricell_eula_verify(string $t): bool
{
    return sentricell_consent_verify($t);
}

function sentricell_eula_redirect_target(string $raw): string
{
    return sentricell_consent_redirect_target($raw);
}

function sentricell_render_eula_modal_if_needed(array $fresh_user): void
{
    sentricell_render_consent_modals_if_needed($fresh_user);
}
