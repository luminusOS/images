export class RelayError extends Error {
  constructor(status, code, message, { headers = {}, reason = code } = {}) {
    super(message);
    this.name = "RelayError";
    this.status = status;
    this.code = code;
    this.headers = headers;
    this.reason = reason;
  }
}
