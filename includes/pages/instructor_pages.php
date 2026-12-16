<?php
declare(strict_types=1);

require_once __DIR__ . '/../../pages/instructor_pages.php';

function handle_inst_grades_post(array $user): void
{
    require_role(['instructor']);
    handle_instructor_post($user, 'inst_grades');
}

function render_inst_dashboard_page(array $user): void
{
    require_role(['instructor']);
    render_instructor_dashboard($user);
}

function render_inst_classes_page(array $user): void
{
    require_role(['instructor']);
    render_instructor_classes($user);
}

function render_inst_grades_page(array $user): void
{
    require_role(['instructor']);
    render_instructor_grades($user);
}

function render_inst_evaluations_page(array $user): void
{
    require_role(['instructor']);
    render_instructor_evaluations($user);
}
