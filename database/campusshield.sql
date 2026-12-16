-- CampusShield Database Schema & Seed Data
-- Target: MariaDB / MySQL (XAMPP)
-- Timezone: Asia/Manila (+08:00)

CREATE DATABASE IF NOT EXISTS campusshield
    CHARACTER SET utf8mb4
    COLLATE utf8mb4_unicode_ci;

USE campusshield;
SET NAMES utf8mb4;
SET time_zone = '+08:00';

-- 1. Users (15 seeded test accounts: 5 staff + 10 students)
CREATE TABLE IF NOT EXISTS users (
    id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(40) NOT NULL UNIQUE,
    email VARCHAR(190) NOT NULL UNIQUE,
    id_number VARCHAR(30) NOT NULL UNIQUE,
    surname VARCHAR(80) NOT NULL,
    first_name VARCHAR(80) NOT NULL,
    full_name VARCHAR(160) NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    grade_password_hash VARCHAR(255) NULL,
    role ENUM('system_administrator','registrar','department_head','instructor','student') NOT NULL DEFAULT 'student',
    department VARCHAR(80) NOT NULL DEFAULT 'CCS',
    is_active TINYINT(1) NOT NULL DEFAULT 1,
    is_pending TINYINT(1) NOT NULL DEFAULT 0,
    must_change_password TINYINT(1) NOT NULL DEFAULT 1,
    must_change_grade_password TINYINT(1) NOT NULL DEFAULT 1,
    failed_login_attempts TINYINT UNSIGNED NOT NULL DEFAULT 0,
    locked_until DATETIME NULL,
    grade_failed_attempts TINYINT UNSIGNED NOT NULL DEFAULT 0,
    grade_locked_until DATETIME NULL,
    profile_photo VARCHAR(255) NULL,
    last_login_at DATETIME NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_users_role_active (role, is_active),
    INDEX idx_users_pending (is_pending)
) ENGINE=InnoDB;

-- 2. Students
CREATE TABLE IF NOT EXISTS students (
    id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id INT UNSIGNED NOT NULL UNIQUE,
    student_number VARCHAR(30) NOT NULL UNIQUE,
    program VARCHAR(30) NOT NULL DEFAULT 'BSIT',
    year_level TINYINT UNSIGNED NOT NULL DEFAULT 3,
    section_name VARCHAR(30) NOT NULL DEFAULT 'CCS-3A',
    enrollment_status ENUM('Enrolled','Enlisted','Pending','On Leave','Graduated') NOT NULL DEFAULT 'Enrolled',
    phone_encrypted TEXT NULL,
    address_encrypted TEXT NULL,
    clearance_registrar ENUM('Cleared','Pending','Hold') NOT NULL DEFAULT 'Cleared',
    clearance_library ENUM('Cleared','Pending','Hold') NOT NULL DEFAULT 'Cleared',
    clearance_accounting ENUM('Cleared','Pending','Hold') NOT NULL DEFAULT 'Cleared',
    clearance_ccs ENUM('Cleared','Pending','Hold') NOT NULL DEFAULT 'Cleared',
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_student_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE RESTRICT,
    CHECK (year_level BETWEEN 1 AND 5)
) ENGINE=InnoDB;

-- 3. Enrollment History
CREATE TABLE IF NOT EXISTS enrollment_history (
    id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    student_id INT UNSIGNED NOT NULL,
    school_year VARCHAR(20) NOT NULL,
    semester VARCHAR(30) NOT NULL,
    status ENUM('Enrolled','Enlisted','Completed','Cancelled') NOT NULL DEFAULT 'Enrolled',
    date_enlisted DATE NOT NULL,
    date_enrolled DATE NULL,
    CONSTRAINT fk_eh_student FOREIGN KEY (student_id) REFERENCES students(id) ON DELETE CASCADE,
    INDEX idx_eh_student (student_id)
) ENGINE=InnoDB;

-- 4. Subjects
CREATE TABLE IF NOT EXISTS subjects (
    id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    code VARCHAR(25) NOT NULL UNIQUE,
    title VARCHAR(160) NOT NULL,
    units TINYINT UNSIGNED NOT NULL DEFAULT 3,
    department VARCHAR(80) NOT NULL DEFAULT 'CCS',
    is_active TINYINT(1) NOT NULL DEFAULT 1
) ENGINE=InnoDB;

-- 5. Classes
CREATE TABLE IF NOT EXISTS classes (
    id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    subject_id INT UNSIGNED NOT NULL,
    instructor_id INT UNSIGNED NOT NULL,
    section_name VARCHAR(30) NOT NULL,
    schedule_text VARCHAR(100) NOT NULL,
    room VARCHAR(60) NOT NULL,
    school_year VARCHAR(20) NOT NULL,
    semester VARCHAR(30) NOT NULL,
    CONSTRAINT fk_class_subject FOREIGN KEY (subject_id) REFERENCES subjects(id) ON DELETE RESTRICT,
    CONSTRAINT fk_class_instructor FOREIGN KEY (instructor_id) REFERENCES users(id) ON DELETE RESTRICT,
    UNIQUE KEY uq_class_offering (subject_id, section_name, school_year, semester),
    INDEX idx_class_instructor (instructor_id)
) ENGINE=InnoDB;

-- 6. Enrollments
CREATE TABLE IF NOT EXISTS enrollments (
    id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    student_id INT UNSIGNED NOT NULL,
    class_id INT UNSIGNED NOT NULL,
    status ENUM('enrolled','withdrawn','completed') NOT NULL DEFAULT 'enrolled',
    enrolled_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_enroll_student FOREIGN KEY (student_id) REFERENCES students(id) ON DELETE RESTRICT,
    CONSTRAINT fk_enroll_class FOREIGN KEY (class_id) REFERENCES classes(id) ON DELETE RESTRICT,
    UNIQUE KEY uq_student_class (student_id, class_id)
) ENGINE=InnoDB;

-- 7. Grades (0-100 scale stored in database)
CREATE TABLE IF NOT EXISTS grades (
    id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    enrollment_id INT UNSIGNED NOT NULL UNIQUE,
    prelim_score DECIMAL(5,2) NULL,
    midterm_score DECIMAL(5,2) NULL,
    final_score DECIMAL(5,2) NULL,
    score DECIMAL(5,2) NULL,
    remarks VARCHAR(30) NULL,
    updated_by INT UNSIGNED NULL,
    updated_at DATETIME NULL,
    CONSTRAINT fk_grade_enrollment FOREIGN KEY (enrollment_id) REFERENCES enrollments(id) ON DELETE CASCADE,
    CONSTRAINT fk_grade_user FOREIGN KEY (updated_by) REFERENCES users(id) ON DELETE SET NULL,
    CHECK (score IS NULL OR (score >= 0.00 AND score <= 100.00))
) ENGINE=InnoDB;

-- 8. Tamper-Evident Grade Audit (INSERT-ONLY for campusshield_app)
CREATE TABLE IF NOT EXISTS grade_audit (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    grade_id INT UNSIGNED NOT NULL,
    enrollment_id INT UNSIGNED NOT NULL,
    student_id INT UNSIGNED NOT NULL,
    class_id INT UNSIGNED NOT NULL,
    previous_score DECIMAL(5,2) NULL,
    new_score DECIMAL(5,2) NOT NULL,
    changed_by INT UNSIGNED NULL,
    reason VARCHAR(500) NOT NULL,
    prev_hmac CHAR(64) NOT NULL,
    entry_hmac CHAR(64) NOT NULL,
    changed_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_ga_grade FOREIGN KEY (grade_id) REFERENCES grades(id) ON DELETE CASCADE,
    CONSTRAINT fk_ga_user FOREIGN KEY (changed_by) REFERENCES users(id) ON DELETE SET NULL,
    INDEX idx_ga_changed_at (changed_at)
) ENGINE=InnoDB;

-- 9. Login History (INSERT-ONLY for campusshield_app)
CREATE TABLE IF NOT EXISTS login_history (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id INT UNSIGNED NULL,
    attempted_username VARCHAR(40) NOT NULL,
    ip_address VARCHAR(45) NOT NULL,
    user_agent VARCHAR(255) NOT NULL DEFAULT '',
    was_successful TINYINT(1) NOT NULL DEFAULT 0,
    failure_reason VARCHAR(120) NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_lh_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
    INDEX idx_lh_created (created_at),
    INDEX idx_lh_attempt (attempted_username, created_at)
) ENGINE=InnoDB;

-- 10. Document & Grade Access Log (INSERT-ONLY for campusshield_app)
CREATE TABLE IF NOT EXISTS document_access_log (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id INT UNSIGNED NULL,
    student_id INT UNSIGNED NULL,
    document_type VARCHAR(50) NOT NULL,
    action_type VARCHAR(30) NOT NULL,
    was_authorized TINYINT(1) NOT NULL DEFAULT 1,
    ip_address VARCHAR(45) NOT NULL,
    details VARCHAR(255) NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_dal_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
    CONSTRAINT fk_dal_student FOREIGN KEY (student_id) REFERENCES students(id) ON DELETE SET NULL,
    INDEX idx_dal_created (created_at)
) ENGINE=InnoDB;

-- 11. Evaluation Submissions (tracks once-per-class-per-semester; separate from answers for anonymity)
CREATE TABLE IF NOT EXISTS evaluation_submissions (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    student_id INT UNSIGNED NOT NULL,
    class_id INT UNSIGNED NOT NULL,
    school_year VARCHAR(20) NOT NULL,
    semester VARCHAR(30) NOT NULL,
    submitted_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_es_student FOREIGN KEY (student_id) REFERENCES students(id) ON DELETE CASCADE,
    CONSTRAINT fk_es_class FOREIGN KEY (class_id) REFERENCES classes(id) ON DELETE CASCADE,
    UNIQUE KEY uq_eval_once (student_id, class_id, school_year, semester)
) ENGINE=InnoDB;

-- 12. Evaluation Answers (INSERT-ONLY for campusshield_app; anonymous - no student_id)
CREATE TABLE IF NOT EXISTS evaluation_answers (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    class_id INT UNSIGNED NOT NULL,
    school_year VARCHAR(20) NOT NULL,
    semester VARCHAR(30) NOT NULL,
    q1_mastery TINYINT UNSIGNED NOT NULL,
    q2_clarity TINYINT UNSIGNED NOT NULL,
    q3_fairness TINYINT UNSIGNED NOT NULL,
    q4_engagement TINYINT UNSIGNED NOT NULL,
    q5_punctuality TINYINT UNSIGNED NOT NULL,
    comments VARCHAR(600) NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_ea_class FOREIGN KEY (class_id) REFERENCES classes(id) ON DELETE CASCADE,
    CHECK (q1_mastery BETWEEN 1 AND 5),
    CHECK (q2_clarity BETWEEN 1 AND 5),
    CHECK (q3_fairness BETWEEN 1 AND 5),
    CHECK (q4_engagement BETWEEN 1 AND 5),
    CHECK (q5_punctuality BETWEEN 1 AND 5)
) ENGINE=InnoDB;

-- 13. Security Incidents
CREATE TABLE IF NOT EXISTS security_incidents (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id INT UNSIGNED NULL,
    incident_type VARCHAR(60) NOT NULL,
    severity ENUM('low','medium','high','critical') NOT NULL DEFAULT 'medium',
    details VARCHAR(1000) NOT NULL,
    ip_address VARCHAR(45) NOT NULL,
    is_resolved TINYINT(1) NOT NULL DEFAULT 0,
    resolved_by INT UNSIGNED NULL,
    resolved_at DATETIME NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_si_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
    CONSTRAINT fk_si_resolver FOREIGN KEY (resolved_by) REFERENCES users(id) ON DELETE SET NULL,
    INDEX idx_si_created (created_at),
    INDEX idx_si_severity (severity)
) ENGINE=InnoDB;

-- 14. Password Reset Requests (no email server; admin-verified)
CREATE TABLE IF NOT EXISTS password_reset_requests (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id INT UNSIGNED NULL,
    requested_username VARCHAR(80) NOT NULL,
    contact_note VARCHAR(255) NOT NULL,
    status ENUM('pending','approved','rejected') NOT NULL DEFAULT 'pending',
    ip_address VARCHAR(45) NOT NULL,
    handled_by INT UNSIGNED NULL,
    handled_at DATETIME NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_prr_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
    CONSTRAINT fk_prr_handler FOREIGN KEY (handled_by) REFERENCES users(id) ON DELETE SET NULL,
    INDEX idx_prr_status (status)
) ENGINE=InnoDB;

-- 15. Academic Settings
CREATE TABLE IF NOT EXISTS academic_settings (
    id TINYINT UNSIGNED PRIMARY KEY DEFAULT 1,
    current_school_year VARCHAR(20) NOT NULL DEFAULT '2026-2027',
    current_semester VARCHAR(30) NOT NULL DEFAULT '1st Semester',
    grading_period ENUM('Prelim','Midterm','Final','Closed') NOT NULL DEFAULT 'Final',
    evaluation_open TINYINT(1) NOT NULL DEFAULT 1,
    updated_by INT UNSIGNED NULL,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    CONSTRAINT fk_as_user FOREIGN KEY (updated_by) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB;

-- 16. Announcements & Newsletters
CREATE TABLE IF NOT EXISTS announcements (
    id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    category ENUM('announcement','newsletter') NOT NULL DEFAULT 'announcement',
    title VARCHAR(180) NOT NULL,
    summary VARCHAR(300) NOT NULL,
    body TEXT NOT NULL,
    posted_by INT UNSIGNED NULL,
    is_published TINYINT(1) NOT NULL DEFAULT 1,
    published_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_ann_user FOREIGN KEY (posted_by) REFERENCES users(id) ON DELETE SET NULL,
    INDEX idx_ann_cat_pub (category, is_published, published_at)
) ENGINE=InnoDB;

-- =====================================================================
-- Seed Data: 15 Test Accounts (5 Staff + 10 Students)
-- Demo account credentials are for local testing only; change or remove these accounts before deployment.
-- Re-running this seed restores these demo accounts and resets their temporary credentials.
-- =====================================================================
INSERT INTO users (
    id, username, email, id_number, surname, first_name, full_name,
    password_hash, grade_password_hash, role, department,
    is_active, is_pending, must_change_password, must_change_grade_password
) VALUES
(1,'admin@slac.edu.ph','admin@slac.edu.ph','EMP-2026-001','Santos','Maria','Maria Santos','$2y$10$beZA46/4vJ/6pEP7DACReuP3HKl7iWVKAv9OqaM1NVawEm.Mmyusu',NULL,'system_administrator','IT Security',1,0,1,0),
(2,'registrar@slac.edu.ph','registrar@slac.edu.ph','EMP-2026-002','Reyes','Elena','Elena Reyes','$2y$10$WDlZ95WyR0NF//kJ9X4Bo.nU4cRv0DgIu9C9ojvfvpWcGcQrG.tPS',NULL,'registrar','Registrar',1,0,1,0),
(3,'depthead.ccs@slac.edu.ph','depthead.ccs@slac.edu.ph','EMP-2026-003','Sadicon','Roberto','Roberto Sadicon','$2y$10$V.8nple8RqeoPfBq0s37IeUv1olpOliJXWVdcqiVKkNfnaTymJ8jG',NULL,'department_head','CCS',1,0,1,0),
(4,'instructor1@slac.edu.ph','instructor1@slac.edu.ph','EMP-2026-004','Almenanza','Marco','Marco Almenanza','$2y$10$9KwBF/huSoEXHWKrwg1FZeaM54O5AYrNXK5tTDvx08NMhR7GDIeHm',NULL,'instructor','CCS',1,0,1,0),
(5,'instructor2@slac.edu.ph','instructor2@slac.edu.ph','EMP-2026-005','Capal','Lorna','Lorna Capal','$2y$10$yqTrNhX.HpvShaxQlX5QOetrPuhPbwHGtxLlwZdnm1R6.sEEl3IhW',NULL,'instructor','CCS',1,0,1,0),
(6,'20261201@slac.edu.ph','20261201@slac.edu.ph','20261201','Aquino','Gabriela','Gabriela Aquino','$2y$10$rcF4Bw6LrJT0l.15MQQg3udfUX.9bS2BMdcVaHtmvE31RKHlfC2nW','$2y$10$iipxVo3pHX0Lv/Y4bnPSduqbz/vNqjiMgqFYsqUkcueCTCpF1u/fK','student','CCS',1,0,1,1),
(7,'20261202@slac.edu.ph','20261202@slac.edu.ph','20261202','Bautista','Miguel','Miguel Bautista','$2y$10$xj9JGJS3de515M6xJY1Fy.92TetbYfbVE8ma2fBIKaFy5NdZRsHHu','$2y$10$hgi4qC81Y7epO/Df..3GEuGKDpKCuAMIg60s/bsZnV/Nt1F7ZKXoO','student','CCS',1,0,1,1),
(8,'20261203@slac.edu.ph','20261203@slac.edu.ph','20261203','Castro','Isabella','Isabella Castro','$2y$10$fe9XLWFrjwPki0pq0xPaIOVs4FIXnDSIrVx2sgPuKEXymYfdoVcJ2','$2y$10$9nNr2YztZSHGv8H0EJWwjulAbfBMdzps8QrhvV5zzG2wFlcL0SJne','student','CCS',1,0,1,1),
(9,'20261204@slac.edu.ph','20261204@slac.edu.ph','20261204','Domingo','Nathan','Nathan Domingo','$2y$10$G1LMBOdNOCibI61qbzhFL.dSfb88tvMSrLBD/54KZ24tZW4GjsZae','$2y$10$3f53QN.VJ0lpP3EW2hxsWegOyIR2y2QE4OM9thDxle6vyA3Rshmqq','student','CCS',1,0,1,1),
(10,'20261205@slac.edu.ph','20261205@slac.edu.ph','20261205','Flores','Sofia','Sofia Flores','$2y$10$RTE/UEuHvF2GUvpqggyQvubwVqgFG2.IVqrRfQsyJpyMnoXjqKduC','$2y$10$cEsooieMINBZox7dgSi2p.0bi6K7CnmVE.UOTdXBHKtPh7tL2teIO','student','CCS',1,0,1,1),
(11,'20261206@slac.edu.ph','20261206@slac.edu.ph','20261206','Gomez','Gabriel','Gabriel Gomez','$2y$10$aOtwM7FrkExeTc6k6Fgxeu9.q3clKGJ2CFoMcGvVRP/yQIltqk8Dy','$2y$10$U9D.Q7/zZdwo7KWGNW9V6uGxolHYftgUZLev0HaDbG1zmFYYMUrU.','student','CCS',1,0,1,1),
(12,'20261207@slac.edu.ph','20261207@slac.edu.ph','20261207','Lopez','Camila','Camila Lopez','$2y$10$jKaxl3C6NvXlJ4/lxaSZlO2hVo2cu/CleOlXwUUFio1Mx650NAnCi','$2y$10$f./KoGu/fJYNocvqX4NsbuR653C8vNw9M2ZTuHYq.8fxZdL.JuMJe','student','CCS',1,0,1,1),
(13,'20261208@slac.edu.ph','20261208@slac.edu.ph','20261208','Navarro','Ethan','Ethan Navarro','$2y$10$0sB1dT5kuc5c9F9jF9nHpu1M5MiW9rMqVgt/ciGW5.aEnbDgDsNPW','$2y$10$urlqtCfbSfkkWkUy1i.HDeQBQLSxfC517P6pPNTFYmEAyVqB3Rc7W','student','CCS',1,0,1,1),
(14,'20261209@slac.edu.ph','20261209@slac.edu.ph','20261209','DelaCruz','Chloe','Chloe DelaCruz','$2y$10$Ytkn09m2PCHH90GuXTg2kuPXgie37nekBpvW/5slf8UvFVJ5AuMtO','$2y$10$0zkd/bZrZa5PTPNi4CrSp.JUjjGgXKdUb6Ch1YYGjEVFwGyb8h7mS','student','CCS',1,0,1,1),
(15,'20261210@slac.edu.ph','20261210@slac.edu.ph','20261210','Ramos','Liam','Liam Ramos','$2y$10$W7QHWn69GpAIHmvpCjpy6O3bCM7HqVKJ07LuRuu/oTGSOZ/Mb1.p6','$2y$10$n8FDaPW5W.TDdorvfTdQNeBLqxUhhPSOjrald25nJVtfcJZsyq6zu','student','CCS',1,0,1,1)
ON DUPLICATE KEY UPDATE
    username = VALUES(username),
    email = VALUES(email),
    id_number = VALUES(id_number),
    surname = VALUES(surname),
    first_name = VALUES(first_name),
    full_name = VALUES(full_name),
    password_hash = VALUES(password_hash),
    grade_password_hash = VALUES(grade_password_hash),
    role = VALUES(role),
    department = VALUES(department),
    is_active = VALUES(is_active),
    is_pending = VALUES(is_pending),
    must_change_password = VALUES(must_change_password),
    must_change_grade_password = VALUES(must_change_grade_password),
    failed_login_attempts = 0,
    locked_until = NULL,
    grade_failed_attempts = 0,
    grade_locked_until = NULL;

-- Apply the current demo login passwords and keep these demo accounts unlocked.
UPDATE users
SET password_hash = CASE username
        WHEN 'admin@slac.edu.ph' THEN '$2y$10$nOLsMEBz/qII7jkiwE0EJueu6d9xXTVDzhsEGXJaKoWfAWSmaKRu2'
        WHEN 'registrar@slac.edu.ph' THEN '$2y$10$GIlrln.dVGwSOXPYgge64ehfqEUQY9.lNlGvz6v9TbdQKcCTC473e'
        WHEN 'depthead.ccs@slac.edu.ph' THEN '$2y$10$CiUOErRseEmTewo7k5D77.EdH7kuv5PRJCxE/ys00NFsUGt9l1U8e'
        WHEN 'instructor1@slac.edu.ph' THEN '$2y$10$OkNWzV1F4QOYGWd6I/6oset.UYKfOVgVprYunXcqVAxl1/OxW0Fr6'
        WHEN 'instructor2@slac.edu.ph' THEN '$2y$10$FRFIH.Ae5fZZdJ5EgyMdCuRrHp7jwm50.PmSfS9EpVbb6x.qTtXRW'
        WHEN '20261201@slac.edu.ph' THEN '$2y$10$IN21uHJf07OyExooU5fOtus3fmK1C0kJ/fHjtkWLqBRvqbyV7Vj.W'
        WHEN '20261202@slac.edu.ph' THEN '$2y$10$pVR/vnXaVv2BAVB6iAyvKeDMV3K0mk3JxjwbibSoqP9PrKfnOqXbW'
        WHEN '20261203@slac.edu.ph' THEN '$2y$10$SU82mCMl98vM9O2xrXSwO.bR0/MDN2QosRlaWdVGN88BPcKtESa1W'
        WHEN '20261204@slac.edu.ph' THEN '$2y$10$BP/2M2JOX/.T6/1JbNo.SOlJ5EPLbmDiH9divQKLhBzgalsbhGZe2'
        WHEN '20261205@slac.edu.ph' THEN '$2y$10$8otLrjyDLNxmp2QkF8fuuurpCVOP1Z9jK7BzeGJ6nrOuvBatArNIu'
        WHEN '20261206@slac.edu.ph' THEN '$2y$10$n3JQrYjA2rCY0cZjUGuNFeX6LLYA1cvqJHpFnY.BdCEe3YeHalmBe'
        WHEN '20261207@slac.edu.ph' THEN '$2y$10$WAExzVpQt71jhjhp1B8ZDuheqOI.NYVOk5EJ2/2bqCMzuw1ZMF/ca'
        WHEN '20261208@slac.edu.ph' THEN '$2y$10$prKI45RIWBvk2/9u74BSbuKEurJ8TxUYiFBJZuEmfhr82dgmgeFNO'
        WHEN '20261209@slac.edu.ph' THEN '$2y$10$FEigS3hr.SEsy3iKfwD0SujdbR7g9cQJ0KQm7zdTPafc3pulkH18K'
        WHEN '20261210@slac.edu.ph' THEN '$2y$10$LMXNH1jjHx8fCF4.RXpEQubhZn2lRSiKd/N3.wQ17xxJo8IEih9VW'
        ELSE password_hash
    END,
    must_change_password = 0,
    must_change_grade_password = CASE WHEN role = 'student' THEN 0 ELSE must_change_grade_password END,
    failed_login_attempts = 0,
    locked_until = NULL,
    grade_failed_attempts = CASE WHEN role = 'student' THEN 0 ELSE grade_failed_attempts END,
    grade_locked_until = CASE WHEN role = 'student' THEN NULL ELSE grade_locked_until END
WHERE username IN (
    'admin@slac.edu.ph',
    'registrar@slac.edu.ph',
    'depthead.ccs@slac.edu.ph',
    'instructor1@slac.edu.ph',
    'instructor2@slac.edu.ph',
    '20261201@slac.edu.ph',
    '20261202@slac.edu.ph',
    '20261203@slac.edu.ph',
    '20261204@slac.edu.ph',
    '20261205@slac.edu.ph',
    '20261206@slac.edu.ph',
    '20261207@slac.edu.ph',
    '20261208@slac.edu.ph',
    '20261209@slac.edu.ph',
    '20261210@slac.edu.ph'
);

INSERT IGNORE INTO students (id, user_id, student_number, program, year_level, section_name, enrollment_status, clearance_registrar, clearance_library, clearance_accounting, clearance_ccs) VALUES
(1,6,'20261201','BSIT',3,'CCS-3A','Enrolled','Cleared','Cleared','Cleared','Cleared'),
(2,7,'20261202','BSIT',3,'CCS-3A','Enrolled','Cleared','Cleared','Pending','Cleared'),
(3,8,'20261203','BSIT',3,'CCS-3A','Enrolled','Cleared','Cleared','Cleared','Cleared'),
(4,9,'20261204','BSCS',3,'CCS-3A','Enrolled','Cleared','Pending','Cleared','Cleared'),
(5,10,'20261205','BSIT',3,'CCS-3A','Enrolled','Cleared','Cleared','Cleared','Cleared'),
(6,11,'20261206','BSIT',3,'CCS-3A','Enrolled','Cleared','Cleared','Cleared','Cleared'),
(7,12,'20261207','BSCS',3,'CCS-3A','Enrolled','Cleared','Cleared','Pending','Cleared'),
(8,13,'20261208','BSIT',3,'CCS-3A','Enrolled','Cleared','Cleared','Cleared','Cleared'),
(9,14,'20261209','BSIT',3,'CCS-3A','Enrolled','Cleared','Cleared','Cleared','Cleared'),
(10,15,'20261210','BSCS',3,'CCS-3A','Enrolled','Cleared','Cleared','Cleared','Cleared');

-- Normalize student numbers for the current demo accounts, including existing local databases.
UPDATE students
SET student_number = CASE id
    WHEN 1 THEN '20261201'
    WHEN 2 THEN '20261202'
    WHEN 3 THEN '20261203'
    WHEN 4 THEN '20261204'
    WHEN 5 THEN '20261205'
    WHEN 6 THEN '20261206'
    WHEN 7 THEN '20261207'
    WHEN 8 THEN '20261208'
    WHEN 9 THEN '20261209'
    WHEN 10 THEN '20261210'
    ELSE student_number
END
WHERE id BETWEEN 1 AND 10 AND user_id BETWEEN 6 AND 15;

INSERT IGNORE INTO enrollment_history (id, student_id, school_year, semester, status, date_enlisted, date_enrolled) VALUES
(1,1,'2026-2027','1st Semester','Enrolled','2026-07-15','2026-07-22'),
(2,1,'2025-2026','2nd Semester','Completed','2026-01-08','2026-01-12'),
(3,2,'2026-2027','1st Semester','Enrolled','2026-07-16','2026-07-23'),
(4,3,'2026-2027','1st Semester','Enrolled','2026-07-15','2026-07-22'),
(5,4,'2026-2027','1st Semester','Enrolled','2026-07-17','2026-07-24'),
(6,5,'2026-2027','1st Semester','Enrolled','2026-07-15','2026-07-21'),
(7,6,'2026-2027','1st Semester','Enrolled','2026-07-18','2026-07-25'),
(8,7,'2026-2027','1st Semester','Enrolled','2026-07-16','2026-07-23'),
(9,8,'2026-2027','1st Semester','Enrolled','2026-07-15','2026-07-22'),
(10,9,'2026-2027','1st Semester','Enrolled','2026-07-19','2026-07-26'),
(11,10,'2026-2027','1st Semester','Enrolled','2026-07-15','2026-07-22');

INSERT IGNORE INTO subjects (id, code, title, units, department) VALUES
(1,'3205 LEC','Information Assurance and Security',3,'CCS'),
(2,'PF311','Event Driven Programming',3,'CCS');

INSERT IGNORE INTO classes (id, subject_id, instructor_id, section_name, schedule_text, room, school_year, semester) VALUES
(1,1,4,'CCS-3A','MWF 9:00 AM - 10:00 AM','CCS Lab 1','2026-2027','1st Semester'),
(2,2,5,'CCS-3A','TTH 1:00 PM - 2:30 PM','CCS Lab 2','2026-2027','1st Semester');

-- All 10 test students enrolled in both 3205 LEC (class 1) and PF311 (class 2)
INSERT IGNORE INTO enrollments (id, student_id, class_id, status) VALUES
(1,1,1,'enrolled'),(2,1,2,'enrolled'),
(3,2,1,'enrolled'),(4,2,2,'enrolled'),
(5,3,1,'enrolled'),(6,3,2,'enrolled'),
(7,4,1,'enrolled'),(8,4,2,'enrolled'),
(9,5,1,'enrolled'),(10,5,2,'enrolled'),
(11,6,1,'enrolled'),(12,6,2,'enrolled'),
(13,7,1,'enrolled'),(14,7,2,'enrolled'),
(15,8,1,'enrolled'),(16,8,2,'enrolled'),
(17,9,1,'enrolled'),(18,9,2,'enrolled'),
(19,10,1,'enrolled'),(20,10,2,'enrolled');

-- Initial 0-100 grades for all 20 enrollments
INSERT IGNORE INTO grades (id, enrollment_id, prelim_score, midterm_score, final_score, score, remarks, updated_by, updated_at) VALUES
(1,1,91.00,92.50,94.00,92.50,'Passed',4,NOW()),
(2,2,88.00,90.00,91.00,89.67,'Passed',5,NOW()),
(3,3,85.00,87.00,88.50,86.83,'Passed',4,NOW()),
(4,4,84.00,86.00,85.00,85.00,'Passed',5,NOW()),
(5,5,93.00,94.00,95.00,94.00,'Passed',4,NOW()),
(6,6,90.00,91.00,92.00,91.00,'Passed',5,NOW()),
(7,7,79.00,81.00,83.00,81.00,'Passed',4,NOW()),
(8,8,82.00,80.00,84.00,82.00,'Passed',5,NOW()),
(9,9,89.00,90.00,91.00,90.00,'Passed',4,NOW()),
(10,10,87.00,88.00,89.00,88.00,'Passed',5,NOW()),
(11,11,76.00,78.00,80.00,78.00,'Passed',4,NOW()),
(12,12,77.00,79.00,81.00,79.00,'Passed',5,NOW()),
(13,13,86.00,88.00,87.00,87.00,'Passed',4,NOW()),
(14,14,85.00,84.00,86.00,85.00,'Passed',5,NOW()),
(15,15,90.00,92.00,91.00,91.00,'Passed',4,NOW()),
(16,16,88.00,89.00,90.00,89.00,'Passed',5,NOW()),
(17,17,83.00,85.00,84.00,84.00,'Passed',4,NOW()),
(18,18,81.00,83.00,82.00,82.00,'Passed',5,NOW()),
(19,19,92.00,93.00,94.00,93.00,'Passed',4,NOW()),
(20,20,89.00,90.00,92.00,90.33,'Passed',5,NOW());

INSERT IGNORE INTO academic_settings (id, current_school_year, current_semester, grading_period, evaluation_open, updated_by)
VALUES (1, '2026-2027', '1st Semester', 'Final', 1, 1);

INSERT IGNORE INTO announcements (id, category, title, summary, body, posted_by, published_at) VALUES
(1,'announcement','Sample Announcement: Academic Records & Grade Security Reminder','Reminder to keep login and grade passwords confidential at all times.','Placeholder notice: Students are reminded to set a strong grade password (at least 10 characters) and never share it with anyone. Never reuse your surname or student number in your password.',1,NOW() - INTERVAL 2 DAY),
(2,'announcement','Sample Announcement: Midterm & Final Clearance Schedule','Clearance verification for SY 2026-2027 1st Semester is now open.','Placeholder notice: Please coordinate with Accounting, Library, and CCS offices for pending clearance items before final document release.',2,NOW() - INTERVAL 5 DAY),
(3,'newsletter','CampusShield Newsletter Issue 1: Protecting Student Privacy Under RA 10173','Highlights of data protection safeguards in our local academic portal.','Placeholder newsletter: Learn how AES-256-GCM field encryption, chained HMAC audit logs, and least-privilege database accounts protect student records.',3,NOW() - INTERVAL 7 DAY),
(4,'newsletter','CampusShield Newsletter Issue 2: Scheduled System Maintenance Notice','Planned offline maintenance window for backup verification.','Placeholder newsletter: Routine database backup and audit log integrity checks are scheduled every Friday at 6:00 PM.',1,NOW() - INTERVAL 10 DAY);

-- =====================================================================
-- Least-Privilege Application Database User: campusshield_app
-- Insert-only (SELECT, INSERT) on: grade_audit, login_history,
-- document_access_log, evaluation_answers
-- =====================================================================
CREATE USER IF NOT EXISTS 'campusshield_app'@'localhost' IDENTIFIED BY 'CHANGE_ME_BEFORE_IMPORT';
CREATE USER IF NOT EXISTS 'campusshield_app'@'127.0.0.1' IDENTIFIED BY 'CHANGE_ME_BEFORE_IMPORT';

GRANT SELECT, INSERT, UPDATE, DELETE ON campusshield.users TO 'campusshield_app'@'localhost', 'campusshield_app'@'127.0.0.1';
GRANT SELECT, INSERT, UPDATE, DELETE ON campusshield.students TO 'campusshield_app'@'localhost', 'campusshield_app'@'127.0.0.1';
GRANT SELECT, INSERT, UPDATE, DELETE ON campusshield.enrollment_history TO 'campusshield_app'@'localhost', 'campusshield_app'@'127.0.0.1';
GRANT SELECT, INSERT, UPDATE, DELETE ON campusshield.subjects TO 'campusshield_app'@'localhost', 'campusshield_app'@'127.0.0.1';
GRANT SELECT, INSERT, UPDATE, DELETE ON campusshield.classes TO 'campusshield_app'@'localhost', 'campusshield_app'@'127.0.0.1';
GRANT SELECT, INSERT, UPDATE, DELETE ON campusshield.enrollments TO 'campusshield_app'@'localhost', 'campusshield_app'@'127.0.0.1';
GRANT SELECT, INSERT, UPDATE, DELETE ON campusshield.grades TO 'campusshield_app'@'localhost', 'campusshield_app'@'127.0.0.1';
GRANT SELECT, INSERT, UPDATE, DELETE ON campusshield.evaluation_submissions TO 'campusshield_app'@'localhost', 'campusshield_app'@'127.0.0.1';
GRANT SELECT, INSERT, UPDATE, DELETE ON campusshield.security_incidents TO 'campusshield_app'@'localhost', 'campusshield_app'@'127.0.0.1';
GRANT SELECT, INSERT, UPDATE, DELETE ON campusshield.password_reset_requests TO 'campusshield_app'@'localhost', 'campusshield_app'@'127.0.0.1';
GRANT SELECT, INSERT, UPDATE, DELETE ON campusshield.academic_settings TO 'campusshield_app'@'localhost', 'campusshield_app'@'127.0.0.1';
GRANT SELECT, INSERT, UPDATE, DELETE ON campusshield.announcements TO 'campusshield_app'@'localhost', 'campusshield_app'@'127.0.0.1';

-- Strictly INSERT + SELECT only (no UPDATE, no DELETE) for immutable logs & anonymous evaluations
GRANT SELECT, INSERT ON campusshield.grade_audit TO 'campusshield_app'@'localhost', 'campusshield_app'@'127.0.0.1';
GRANT SELECT, INSERT ON campusshield.login_history TO 'campusshield_app'@'localhost', 'campusshield_app'@'127.0.0.1';
GRANT SELECT, INSERT ON campusshield.document_access_log TO 'campusshield_app'@'localhost', 'campusshield_app'@'127.0.0.1';
GRANT SELECT, INSERT ON campusshield.evaluation_answers TO 'campusshield_app'@'localhost', 'campusshield_app'@'127.0.0.1';

FLUSH PRIVILEGES;
