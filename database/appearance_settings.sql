-- CampusShield Appearance Settings Migration
-- Adds appearance_settings table without dropping any existing tables.
USE campusshield;

CREATE TABLE IF NOT EXISTS appearance_settings (
    id TINYINT UNSIGNED PRIMARY KEY DEFAULT 1,
    school_name VARCHAR(200) NOT NULL DEFAULT 'St. Louis Anne Colleges of San Pedro, Laguna',
    portal_title VARCHAR(150) NOT NULL DEFAULT 'CampusShield Student & Academic Portal',
    vision_text TEXT NOT NULL,
    mission_text TEXT NOT NULL,
    objectives_text TEXT NOT NULL,
    welcome_title VARCHAR(200) NOT NULL DEFAULT 'Welcome to St. Louis Anne Colleges of San Pedro, Laguna',
    welcome_subtitle VARCHAR(255) NOT NULL DEFAULT 'Your central hub for managing your academic journey',
    primary_color CHAR(7) NOT NULL DEFAULT '#2563EB',
    sidebar_color CHAR(7) NOT NULL DEFAULT '#1E293B',
    button_color CHAR(7) NOT NULL DEFAULT '#1D4ED8',
    background_color CHAR(7) NOT NULL DEFAULT '#F4F7FB',
    school_logo_path VARCHAR(255) NULL,
    college_logo_path VARCHAR(255) NULL,
    login_bg_path VARCHAR(255) NULL,
    banner_bg_path VARCHAR(255) NULL,
    updated_by INT UNSIGNED NULL,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    CONSTRAINT fk_appearance_user FOREIGN KEY (updated_by) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB;

INSERT IGNORE INTO appearance_settings (
    id, school_name, portal_title,
    vision_text, mission_text, objectives_text,
    welcome_title, welcome_subtitle,
    primary_color, sidebar_color, button_color, background_color
) VALUES (
    1,
    'St. Louis Anne Colleges of San Pedro, Laguna',
    'CampusShield Academic Portal',
    'Placeholder Vision: A premier learning institution in San Pedro, Laguna committed to academic excellence, ethical leadership, and secure digital stewardship.',
    'Placeholder Mission: To deliver quality, accessible, and values-centered education while safeguarding institutional integrity and student records.',
    'Placeholder Objectives: Foster critical thinking, uphold data privacy under RA 10173, and equip learners with industry-ready competencies.',
    'Welcome to St. Louis Anne Colleges of San Pedro, Laguna',
    'Your central hub for managing your academic journey',
    '#2563EB',
    '#1E293B',
    '#1D4ED8',
    '#F4F7FB'
);

GRANT SELECT, INSERT, UPDATE ON campusshield.appearance_settings TO 'campusshield_app'@'localhost';
GRANT SELECT, INSERT, UPDATE ON campusshield.appearance_settings TO 'campusshield_app'@'127.0.0.1';
FLUSH PRIVILEGES;
