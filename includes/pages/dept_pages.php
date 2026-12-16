<?php
declare(strict_types=1);

require_once __DIR__ . '/../../pages/registrar_dept_pages.php';

function render_dept_dashboard_page(array $user): void
{
    require_role(['department_head']);
    render_dept_dashboard($user);
}

function render_dept_classes_page(array $user): void
{
    require_role(['department_head']);
    render_dept_classes($user);
}

function render_dept_reports_page(array $user): void
{
    require_role(['department_head']);
    render_dept_reports($user);
}

function render_dept_evaluations_page(array $user): void
{
    require_role(['department_head']);
    render_dept_evaluations($user);
}
