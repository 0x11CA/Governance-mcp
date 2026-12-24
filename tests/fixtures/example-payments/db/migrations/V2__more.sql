ALTER TABLE Payments ADD COLUMN reference VARCHAR(40) NULL COMMENT 'Payment reference';
INSERT INTO Customers (companyName, contactEmail, createdAt) VALUES ('Never Read Ltd', 'never-read@example.com', NOW());
