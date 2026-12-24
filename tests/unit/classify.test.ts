import { test } from "node:test";
import assert from "node:assert/strict";
import { inferField, isFreeForm, words } from "../../src/core/classify.js";

const f = (name: string, type = "varchar(255)", comment: string | null = null) => ({ name, type, nullable: true, comment, generated: false });
const cats = (entity: string, name: string, type?: string, comment?: string | null) => inferField(entity, f(name, type, comment)).categories.sort();

test("splits camelCase, snake_case and acronyms into words", () => {
  assert.deepEqual(words("dateOfBirthEnc"), ["date", "of", "birth", "enc"]);
  assert.deepEqual(words("national_id_number"), ["national", "id", "number"]);
  assert.deepEqual(words("IBANValue"), ["iban", "value"]);
  assert.deepEqual(words("items[].iban"), ["items", "iban"]);
});

test("finds personal and sensitive fields", () => {
  assert.deepEqual(cats("Customers", "contactEmail"), ["PERSONAL"]);
  assert.deepEqual(cats("Customers", "date_of_birth"), ["PERSONAL"]);
  assert.deepEqual(cats("Customers", "passportNumber"), ["GOVERNMENT_ID"]);
  assert.deepEqual(cats("Customers", "nationalIdEnc"), ["GOVERNMENT_ID"]);
  assert.deepEqual(cats("Accounts", "iban"), ["FINANCIAL_ID"]);
  assert.deepEqual(cats("Users", "passwordHash"), ["CREDENTIAL"]);
  assert.deepEqual(cats("Cards", "cvv"), ["CARD_AUTH_DATA"]);
  assert.deepEqual(cats("Cards", "pin_block"), ["CARD_AUTH_DATA"]);
  assert.deepEqual(cats("Cards", "card_number"), ["CARD_DATA"]);
  assert.deepEqual(cats("Patients", "medicalNotes"), ["SPECIAL_CATEGORY"]);
  assert.deepEqual(cats("Users", "name"), ["PERSONAL"]);
});

test("false positives: fields ABOUT the data are not the data", () => {
  for (const n of ["emailVerifiedAt", "passwordChangedAt", "isEmailConfirmed", "phoneCountryCode", "tokenType", "addressId", "maxPasswordAttempts", "emailTemplate", "hasPassport", "passwordResetAt"]) {
    assert.deepEqual(cats("Users", n), [], n);
  }
  for (const n of ["mustResetPassword", "forcePasswordReset", "changePasswordUrl"]) assert.deepEqual(cats("Users", n), [], n);
  for (const n of ["password", "cardNumber", "ssnOnFile"]) assert.deepEqual(cats("Users", n, "tinyint(1)"), [], `${n} as a flag`);
  assert.deepEqual(cats("Users", "password", "varchar(64)"), ["CREDENTIAL"], "a text password is still found");
  assert.deepEqual(cats("Users", "newPassword", "varchar(64)"), ["CREDENTIAL"], "a new password value is still found");
  for (const n of ["noPassportReasonCodeId", "passportCountryId", "ibanBankId", "cardTypeId"]) assert.deepEqual(cats("Parties", n, "bigint unsigned"), [], `${n} is a reference`);
  assert.deepEqual(cats("Parties", "nationalId"), ["GOVERNMENT_ID"], "the term owns the final Id");
  assert.deepEqual(cats("Companies", "name"), [], "a company name is not personal");
  assert.deepEqual(cats("Companies", "companyName"), []);
  assert.deepEqual(cats("Regions", "japan"), [], "no substring matches");
  assert.deepEqual(cats("Items", "keyVersion"), []);
});

test("protection hints are inferred, never declared", () => {
  assert.equal(inferField("Users", f("passwordHash")).protection?.value, "hashed");
  assert.equal(inferField("Users", f("passwordHash")).protection?.basis, "inferred");
  assert.equal(inferField("C", f("ibanEnc", "varbinary(256)")).protection?.value, "encrypted");
  assert.equal(inferField("C", f("iban", "varchar(34)", "AES-GCM encrypted by the app")).protection?.value, "encrypted");
  assert.equal(inferField("C", f("panLast4")).protection?.value, "masked");
  assert.equal(inferField("C", f("iban")).protection, null);
});

test("names and address parts are personal unless the table describes an organisation", () => {
  for (const n of ["legalName", "nickname", "accountHolderName", "payeeName", "counterpartyName", "screenedName", "matchedName", "alias", "maidenName"]) assert.deepEqual(cats("Recipients", n), ["PERSONAL"], n);
  for (const n of ["city", "addressLine1", "line2", "buildingNo", "flatNumber", "poBox", "district", "landmark"]) assert.deepEqual(cats("Recipients", n), ["PERSONAL"], n);
  for (const n of ["city", "addressLine1", "legalName", "accountHolderName"]) {
    assert.deepEqual(cats("MerchantAddresses", n), [], `${n} in an organisation table`);
    assert.deepEqual(cats("VendorProfiles", n), [], `${n} in an organisation table`);
  }
  assert.deepEqual(cats("CompanyParties", "city"), ["PERSONAL"], "people linked to a company are still people");
  assert.deepEqual(cats("Recipients", "cityId", "bigint"), [], "a reference to a city is not the city");
});

test("masked, hashed and fingerprinted account numbers are financial identifiers", () => {
  for (const n of ["accountMasked", "maskedAccount", "accountFingerprint", "accountHash", "accountLast4"]) assert.deepEqual(cats("PayoutAccounts", n), ["FINANCIAL_ID"], n);
});

test("free-form fields are recognised by name or type, configuration JSON is not", () => {
  for (const [n, t] of [["notes", "text"], ["internalRemarks", "varchar(500)"], ["answersJson", "json"], ["valueText", "text"], ["valueEnc", "varbinary(512)"], ["payload", "json"], ["memo", "varchar(255)"], ["attachment", "longblob"], ["extraData", "json"]] as const) {
    assert.ok(isFreeForm(f(n, t)), n);
  }
  for (const [n, t] of [["validationRules", "json"], ["payloadSchema", "json"], ["optionsConfig", "json"], ["defaultValue", "json"], ["bodyHtml", "longtext"], ["status", "varchar(20)"], ["notesCount", "int"]] as const) {
    assert.ok(!isFreeForm(f(n, t)), n);
  }
  assert.ok(!isFreeForm({ ...f("notes", "text"), generated: true }), "a generated column is calculated");
});
