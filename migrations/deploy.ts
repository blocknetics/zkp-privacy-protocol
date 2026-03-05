// Migrations are an early feature. Currently, they're nothing more than this
// temporary script. In the future, these will be style-checked, versioned, and
// potentially integrated with a CLI.
const anchor = require("@coral-xyz/anchor");

module.exports = async function (provider) {
    anchor.setProvider(provider);
};
