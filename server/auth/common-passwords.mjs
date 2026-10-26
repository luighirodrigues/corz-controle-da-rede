// Version 2026-10-22. Local denylist: common bases plus predictable suffixes.
export const commonPasswords = new Set([
  "password",
  "passwordpassword",
  "password123456789",
  "password1234567890",
  "123456789012345",
  "1234567890123456",
  "123456789123456789",
  "qwertyuiopasdfgh",
  "qwertyuiop123456",
  "correcthorsebatterystaple",
  "correct horse battery staple",
  "adminadminadmin",
  "administrator123",
  "administrator12345",
  "letmeinletmein",
  "welcome",
  "welcomewelcome",
  "iloveyou",
  "senha",
  "senhasenha",
  "changeme",
  "corzcorzcorzcorz",
  "huawei",
  "123456",
  "123456789",
  "qwerty",
]);
export function isCommonPassword(value) {
  const normalized = value.toLowerCase().replace(/[\s!@#$%^&*._-]/g, "");
  return (
    commonPasswords.has(value.toLowerCase()) ||
    commonPasswords.has(normalized) ||
    commonPasswords.has(normalized.replace(/\d+$/, ""))
  );
}
