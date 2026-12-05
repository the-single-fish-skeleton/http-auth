"use strict";

// Importing crypto module.
const crypto = require("crypto");
const utils = {};

// Generates md5 hash of input.
utils.md5 = input => {
  let hash = crypto.createHash("MD5");
  hash.update(input);

  return hash.digest("hex");
};

// Generates sha1 hash of input.
utils.sha1 = input => {
  let hash = crypto.createHash("sha1");
  hash.update(input);

  return hash.digest("base64");
};

utils.sha256 = input => {
  let hash = crypto.createHash("sha256");
  hash.update(input);

  return hash.digest("hex");
}

// Encode to base64 string.
utils.base64 = input => {
  return Buffer.from(input, "utf8").toString("base64");
};

// Decodes base64 string.
utils.decodeBase64 = input => {
  return Buffer.from(input, "base64").toString("utf8");
};

utils.randomHexString = (chars) => {
  const bytes = (chars % 2) ? Math.floor(chars/2) : chars/2;
  let token = crypto.randomBytes(bytes).toString('hex');
  if (chars % 2) token += "0";
  return token;
};

// Export utils.
module.exports = utils;
