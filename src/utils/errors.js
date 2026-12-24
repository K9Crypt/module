// Caller-facing option errors. These carry no information about the payload,
// so they are the only errors allowed to escape the generic crypto failures.
class OptionError extends TypeError {}

exports.OptionError = OptionError;

exports.optionError = (message) => new OptionError(message);

exports.optionRangeError = (message) => {
  const err = new RangeError(message);
  err.name = 'OptionRangeError';
  err.isOptionError = true;
  return err;
};

exports.isOptionError = (err) =>
  err instanceof OptionError || (err instanceof RangeError && err.isOptionError === true);
