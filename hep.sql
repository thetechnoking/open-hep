-- -----------------------------------------------------
-- Database `homer_data`
-- -----------------------------------------------------
-- CREATE DATABASE IF NOT EXISTS `homer_data` DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
-- USE `homer_data`;

-- NOTE: Create a user like this:
-- CREATE USER 'homer_user'@'%' IDENTIFIED BY 'homer_pass';
-- GRANT ALL PRIVILEGES ON `homer_data`.* TO 'homer_user'@'%';
-- FLUSH PRIVILEGES;

-- -----------------------------------------------------
-- Table `call_correlation`
--
-- This is the master pivot table. Every logical call,
-- identified by its HEP correlation_id, gets one row.
-- -----------------------------------------------------
CREATE TABLE IF NOT EXISTS `call_correlation` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `correlation_id` VARCHAR(255) NOT NULL,
  `first_seen` DATETIME(6) NOT NULL,
  `last_seen` DATETIME(6) NOT NULL,
  PRIMARY KEY (`id`),
  UNIQUE INDEX `correlation_id_UNIQUE` (`correlation_id` ASC)
) ENGINE=InnoDB;

-- -----------------------------------------------------
-- Table `sip_dialog`
--
-- This table maps the M:N relationship between one
-- logical call (correlation_ref_id) and its many
-- potential SIP dialogs/branches.
-- -----------------------------------------------------
CREATE TABLE IF NOT EXISTS `sip_dialog` (
  `correlation_ref_id` BIGINT UNSIGNED NOT NULL,
  `sip_call_id` VARCHAR(255) NOT NULL,
  `sip_from_tag` VARCHAR(255) NOT NULL,
  `sip_to_tag` VARCHAR(255) NOT NULL,
  
  -- This composite key efficiently maps the dialog to the
  -- master call record and prevents duplicates.
  PRIMARY KEY (`correlation_ref_id`, `sip_call_id`, `sip_from_tag`),
  
  -- Index for fast lookups by Call-ID alone
  INDEX `idx_call_id` (`sip_call_id` ASC),
  
  -- The FK constraint IS allowed here, as sip_dialog is NOT partitioned.
  CONSTRAINT `fk_sip_dialog_correlation`
    FOREIGN KEY (`correlation_ref_id`)
    REFERENCES `call_correlation` (`id`)
    ON DELETE CASCADE
    ON UPDATE NO ACTION
) ENGINE=InnoDB;

-- -----------------------------------------------------
-- Table `sip_capture_data`
--
-- This is the high-volume table for storing individual
-- SIP messages. It is partitioned by day.
-- -----------------------------------------------------
CREATE TABLE IF NOT EXISTS `sip_capture_data` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `correlation_ref_id` BIGINT UNSIGNED NOT NULL,
  `create_time` DATETIME(6) NOT NULL,
  
  -- Key SIP Data for searching
  `method` VARCHAR(50) DEFAULT NULL,
  `reply_reason` VARCHAR(100) DEFAULT NULL,
  `ruri` VARCHAR(1024) DEFAULT NULL,
  `ruri_user` VARCHAR(255) DEFAULT NULL,
  `sip_call_id` VARCHAR(255) DEFAULT NULL,
  
  -- Network Data
  `source_ip` VARCHAR(45) NOT NULL,
  `source_port` INT UNSIGNED NOT NULL,
  `dest_ip` VARCHAR(45) NOT NULL,
  `dest_port` INT UNSIGNED NOT NULL,
  
  -- The Raw Payload
  `raw_msg` BLOB NOT NULL,
  
  -- Partitioning key (create_time) must be in the primary key
  PRIMARY KEY (`id`, `create_time`),
  
  -- Indexes for common queries
  INDEX `idx_correlation_ref` (`correlation_ref_id` ASC),
  INDEX `idx_create_time` (`create_time` ASC),
  INDEX `idx_sip_call_id` (`sip_call_id` ASC)
  
  -- -----------------------------------------------------
  -- !! REMOVED FOREIGN KEY CONSTRAINT !!
  -- This was removed because partitioned tables do not
  -- support foreign keys. The application logic in
  -- hep-server.js enforces this relationship at runtime.
  -- -----------------------------------------------------
  -- CONSTRAINT `fk_sip_capture_correlation`
  --   FOREIGN KEY (`correlation_ref_id`)
  --   REFERENCES `call_correlation` (`id`)
  --   ON DELETE CASCADE
  --   ON UPDATE NO ACTION
) ENGINE=InnoDB
-- This partitioning replaces legacy rotation scripts.
-- A maintenance job must add/drop partitions.
PARTITION BY RANGE (TO_DAYS(create_time)) (
  PARTITION p_init VALUES LESS THAN (TO_DAYS('2024-01-01'))
);

-- -----------------------------------------------------
-- Table `rtcp_report`
--
-- This high-volume table stores QoS metrics from
-- RTPEngine (HEP Type 5). It is partitioned by day.
-- -----------------------------------------------------
CREATE TABLE IF NOT EXISTS `rtcp_report` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `correlation_ref_id` BIGINT UNSIGNED NOT NULL,
  `create_time` DATETIME(6) NOT NULL,
  
  -- Key RTCP Data
  `ssrc` BIGINT UNSIGNED NOT NULL,
  `report_type` VARCHAR(50) NOT NULL COMMENT 'e.g., SR, RR, XR-VoIPMetrics',
  
  -- Key QoS Metrics from RTPEngine JSON [30]
  `packet_loss` DECIMAL(5,2) DEFAULT NULL COMMENT 'Packet loss percentage',
  `jitter` DECIMAL(10,2) DEFAULT NULL COMMENT 'Jitter in milliseconds',
  `r_factor` DECIMAL(5,1) DEFAULT NULL COMMENT 'E-Model R-Factor [31]',
  `mos_score` DECIMAL(3,2) DEFAULT NULL COMMENT 'Calculated MOS-LQ [32, 33]',
  
  -- Store the original JSON for debugging and future analysis
  `raw_json` JSON DEFAULT NULL,
  
  PRIMARY KEY (`id`, `create_time`),
  
  -- Indexes for common queries
  INDEX `idx_correlation_ref` (`correlation_ref_id` ASC),
  INDEX `idx_create_time` (`create_time` ASC),
  INDEX `idx_ssrc` (`ssrc` ASC)
  
  -- -----------------------------------------------------
  -- !! REMOVED FOREIGN KEY CONSTRAINT !!
  -- This was removed because partitioned tables do not
  -- support foreign keys. The application logic in
  -- hep-server.js enforces this relationship at runtime.
  -- -----------------------------------------------------
  -- CONSTRAINT `fk_rtcp_report_correlation`
  --   FOREIGN KEY (`correlation_ref_id`)
  --   REFERENCES `call_correlation` (`id`)
  --   ON DELETE CASCADE
  --   ON UPDATE NO ACTION
) ENGINE=InnoDB
PARTITION BY RANGE (TO_DAYS(create_time)) (
  PARTITION p_init VALUES LESS THAN (TO_DAYS('2024-01-01'))
);

-- -----------------------------------------------------
-- Table `known_nodes`
--
-- This table stores the IP addresses of known nodes
-- and classifies them as internal or external.
-- -----------------------------------------------------
CREATE TABLE IF NOT EXISTS `known_nodes` (
  `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
  `ip_address` VARCHAR(45) NOT NULL,
  `type` ENUM('internal', 'external') NOT NULL,
  `name` VARCHAR(255) NOT NULL,
  PRIMARY KEY (`id`),
  UNIQUE INDEX `ip_address_UNIQUE` (`ip_address` ASC)
) ENGINE=InnoDB;
