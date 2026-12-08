"use strict";

// Base class.
const Base = require("./base");

// Utility module.
const utils = require("./utils");

// Unique id.
const { v4: uuid } = require("uuid");

// Reuse.
const digestSchemeRegExp = /^digest\s(.*)/i;

// Define digest auth.
class Digest extends Base {
  // Constructor.
  constructor(options, checker) {
    super(options, checker);

    // Array of random strings sent to clients.
    this.nonces = [];

    // Algorithm of encryption, could be MD5 or MD5-sess 
    // or SHA-256 or SHA-256-sess
    // or MD5-newcompat or MD5-sess-newcompat
    //, default is MD5.
    // if (options.algorithm !== "MD5-sess"
    //   && options.algorithm !== "SHA-256"
    //   && options.algorithm !== "SHA-256-sess"
    //   && options.algorithm !== "MD5-newcompat"
    //   && options.algorithm !== "MD5-sess-newcompat"
    // ) {
    //   this.options.algorithm = "MD5";
    // }
    // Algorithm of encryption, could be MD5 or MD5-sess or SHA-256 or SHA-256-sess
    // default is MD5.
    switch (options.algorithm) {
    case 'MD5-sess':
      this.options.algorithm = "MD5-sess";
      break;
    case 'SHA-256':
      this.options.algorithm = "SHA-256";
      break;
    case 'SHA-256-sess':
      this.options.algorithm = "SHA-256-sess";
      break;
    case 'MD5-newcompat':
      this.options.algorithm = "MD5-newcompat";
      break;
    case 'MD5-sess-newcompat':
      this.options.algorithm = "MD5-sess-newcompat";
      break;
    case 'MD5':
    default:
      this.options.algorithm = "MD5";
      break;
    }

    // Quality of protection is by default auth.
    if (options.qop === "none") {
      this.options.qop = "";
    } else {
      this.options.qop = "auth";
    } 
    // Quality of protection no auth-int unfortunately

    // Generated once when constructor is called by default and persists
    this.opaque = this.getUtilHash(
      uuid(), this.options.algorithm
    );
  }

  getUtilHash(input, algorithm) {
    let result = "";
    if (algorithm === "MD5" 
      || algorithm === "MD5-sess")
        result = utils.md5(input);
    else if (algorithm === "SHA-256" 
      || algorithm === "SHA-256-sess")
        result = utils.sha256(input);
    else if (algorithm === "MD5-newcompat"
      || algorithm === "MD5-sess-newcompat")
        result = utils.md5(input);

    return result;
  }

  // Process user line.
  processLine(line) {
    let tokens = line.split(":");

    // We need only users for given realm.
    if (this.options.realm === tokens[1]) {
      this.options.users.push({ username: tokens[0], hash: tokens[2] });
    }
  }

  // Parse authorization heder.
  parseAuthorization(header) {
    let match = header.match(digestSchemeRegExp);
    if (match) {
      let opts = {};
      let params = match[1];

      // Split the parameters by comma.
      let tokens = params.split(/,(?=(?:[^"]|"[^"]*")*$)/g);
      // Parse parameters.
      let i = 0;
      let len = tokens.length;

      while (i < len) {
        // Strip quotes and whitespace.
        let param = /(\w+)=["]?([^"]*)["]?$/.exec(tokens[i]);
        if (param) {
          opts[param[1]] = param[2];
        }

        ++i;
      }

      // Return options.
      return opts;
    }
  }

  // Validating hash.
  validate(ha2, co, hash) {
    let ha1 = hash;

    // Algorithm.
    if (co.algorithm === "MD5-sess") {
      ha1 = utils.md5(`${ha1}:${co.nonce}:${co.cnonce}`);
    }
    else if (co.algorithm === "SHA-256-sess") {
      ha1 = utils.sha256(`${ha1}:${co.nonce}:${co.cnonce}`);
    }

    let response = undefined;

    // Quality of protection.
    if (co.qop === "auth") {
      if (co.algorithm === "SHA-256" || co.algorithm === "SHA-256-sess") {
        const data =
          `${co.nonce}:${co.nc}:${co.cnonce}:${co.qop}:${ha2}`;
        // KD(secret, data) = H(concat(secret, ":", data))
        response = utils.sha256(`${ha1}:${data}`);
      }
      else if (co.algorithm === "MD5-newcompat" || co.algorithm === "MD5-sess-newcompat") {
        // new algorithm, with keyed digest
        const data =
          `${co.nonce}:${co.nc}:${co.cnonce}:${co.qop}:${ha2}`;
        response = utils.md5(`${ha1}:${data}`);
      }
      else if (co.algorithm === "MD5" || co.algorithm === "MD5-sess") {
        // old algorithm, no keyed digest
        response = utils.md5(
          `${ha1}:${co.nonce}:${co.nc}:${co.cnonce}:${co.qop}:${ha2}`
        );
      }
    } 
    else if (co.qop === "") {
      if (co.algorithm === "MD5" 
        || co.algorithm === "MD5-sess")
          response = utils.md5(`${ha1}:${co.nonce}:${ha2}`);
      else if (co.algorithm === "SHA-256" 
        || co.algorithm === "SHA-256-sess")
          response = utils.sha256(`${ha1}:${co.nonce}:${ha2}`);
      else if (co.algorithm === "MD5-newcompat"
        || co.algorithm === "MD5-sess-newcompat")
          response = utils.md5(`${ha1}:${co.nonce}:${ha2}`);
    }
    else {
      // co.qop === "auth-int" no integrity protection
      throw new Error("Not implemented!");
    }

    // If calculated response is equal to client's response.
    return response === co.response;
  }

  // Searching for user.
  findUser(req, co, callback) {
    if (this.validateNonce(co.nonce, co.qop, co.nc, co.cnonce)) {
      // the rest as usual
      let ha2 = this.getUtilHash(`${req.method}:${co.uri}`, co.algorithm);

      if (this.checker) {
        // Custom authentication.
        this.checker.apply(this, [
          co.username,
          hash => {
            let params = undefined;

            if (hash instanceof Error) {
              params = [hash];
            } else {
              params = [
                { user: co.username, pass: !!this.validate(ha2, co, hash) }
              ];
            }

            // Call callback.
            callback.apply(this, params);
          },
          req
        ]);
      } else {
        let pass = false;

        // File based, loop users to find the matching one.
        this.options.users.forEach(user => {
          if (
            user.username === co.username &&
            this.validate(ha2, co, user.hash)
          ) {
            pass = true;
          }
        });

        callback.apply(this, [{ user: co.username, pass: pass }]);
      }
    } else {
      callback.apply(this, [{ stale: true }]);
    }
  }

  // Remove nonces.
  removeNonces(noncesToRemove) {
    // this is a O(n^2) algorithm
    noncesToRemove.forEach(nonce => {
      const isMatchNonce = (sNonce => sNonce[0] === nonce);
      let index = this.nonces.findIndex(isMatchNonce);
      if (index != -1) {
        this.nonces.splice(index, 1);
      }
    });
  }

  // Validate nonce.
  validateNonce(nonce, qop, nc, cnonce) {
    let found = false;

    // Current time.
    let now = Date.now();

    // Nonces for removal.
    let noncesToRemove = [];

    // Request counter is hexadecimal.
    let ncNum = Number.parseInt(nc, 16);

    // Searching for not expired ones.
    this.nonces.forEach(serverNonce => {
      if (serverNonce[1] + 3600000 > now) {
        if (serverNonce[0] === nonce) {
          if (qop) {
            if (ncNum > serverNonce[2]) {
              found = true;
              serverNonce[2] = ncNum;
              serverNonce[3] = cnonce;
            }
          } else {
            found = true;
            serverNonce[3] = cnonce;
          }
        }
      } else {
        noncesToRemove.push(serverNonce);
      }
    });

    // Remove expired nonces.
    this.removeNonces(noncesToRemove);

    return found;
  }

  // Generates and returns new random nonce.
  askNonce() {
    let nonce = this.getUtilHash(uuid(), this.options.algorithm);
    let cnonce = ""; // empty for first interaction
    this.nonces.push([nonce, Date.now(), 0, cnonce]);

    return nonce;
  }

  // Gets and returns the current opaque
  askOpaque() {
    return this.opaque;
  }

  // Gets and returns the current cnonce attached to nonce
  askCnonce(nonce) {
    const isMatchNonce = (sNonce => sNonce[0] === nonce);
    let index = this.nonces.findIndex(isMatchNonce);
    if (index !== -1) {
      return "";
    }
    else {
      return this.nonces[index][3];
    }
  }

  // Generates request header.
  generateHeader(result) {
    let nonce = this.askNonce();
    let stale = result.stale ? true : false;
    const opaque = this.askOpaque();
    const cnonce = this.askCnonce(nonce);
    // Returning it.
    if (cnonce === "") // first interaction with client, no cnonce
      return `Digest realm="${this.options.realm}", qop="${this.options.qop}", nonce="${nonce}", algorithm=${this.options.algorithm}, stale=${stale}, opaque="${opaque}"`;
    else
      return `Digest realm="${this.options.realm}", qop="${this.options.qop}", nonce="${nonce}", algorithm=${this.options.algorithm}, stale=${stale}, opaque="${opaque}", cnonce="${cnonce}"`;
  }
}

// Export digest auth.
module.exports = (options, checker) => {
  return new Digest(options, checker);
};
