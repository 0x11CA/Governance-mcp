-- Synthetic schema for tests. Invented names and data only.
CREATE TABLE Customers (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  companyName VARCHAR(200) NOT NULL COMMENT 'Legal name of the business customer',
  contactEmail VARCHAR(320) NOT NULL,
  contactPhone VARCHAR(40) NULL,
  nationalIdEnc VARBINARY(512) NULL COMMENT 'Encrypted national ID of the main contact',
  dateOfBirth DATE NULL,
  emailVerifiedAt DATETIME(6) NULL,
  createdAt DATETIME(6) NOT NULL,
  closedAt DATETIME(6) NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uq_Customers__id (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='Business customers';

CREATE TABLE Users (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  customerId BIGINT UNSIGNED NOT NULL,
  email VARCHAR(320) NOT NULL,
  passwordHash VARCHAR(255) NOT NULL COMMENT 'Argon2id encoded hash',
  resetToken VARCHAR(64) NULL,
  mfaSecretEnc VARBINARY(256) NULL,
  passwordChangedAt DATETIME(6) NULL,
  lastLoginIp VARBINARY(16) NULL,
  PRIMARY KEY (id),
  CONSTRAINT fk_Users__customerId FOREIGN KEY (customerId) REFERENCES Customers (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE Beneficiaries (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  customerId BIGINT UNSIGNED NOT NULL,
  fullName VARCHAR(200) NOT NULL,
  accountNumber VARCHAR(34) NOT NULL,
  PRIMARY KEY (id),
  CONSTRAINT fk_Beneficiaries__customerId FOREIGN KEY (customerId) REFERENCES Customers (id)
) ENGINE=InnoDB DEFAULT CHARSET=latin1;

CREATE TABLE Payments (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  customerId BIGINT UNSIGNED NOT NULL,
  beneficiaryId BIGINT UNSIGNED NOT NULL,
  amount DECIMAL(20,6) NOT NULL,
  fee DOUBLE NOT NULL,
  createdAt DATETIME(6) NOT NULL,
  PRIMARY KEY (id),
  CONSTRAINT fk_Payments__customerId FOREIGN KEY (customerId) REFERENCES Customers (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE CardsOnFile (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  customerId BIGINT UNSIGNED NOT NULL,
  pan VARCHAR(19) NOT NULL,
  cvv CHAR(4) NULL,
  PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE AuditLog (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  action VARCHAR(64) NOT NULL,
  actorEmail VARCHAR(320) NULL,
  occurredAt DATETIME(6) NOT NULL,
  PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='Who did what';

CREATE TABLE Countries (
  code CHAR(2) NOT NULL,
  name VARCHAR(100) NOT NULL,
  PRIMARY KEY (code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

DELIMITER ;;
CREATE TRIGGER trg_AuditLog__no_update BEFORE UPDATE ON AuditLog FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'AuditLog is append-only';
END ;;
CREATE TRIGGER trg_AuditLog__no_delete BEFORE DELETE ON AuditLog FOR EACH ROW
BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'AuditLog is append-only';
END ;;
DELIMITER ;
