'use strict';
const { principalOf } = require('../src/core/principal');
// A principal as HTTP builds it for a live browser session of user `id`.
const asUser = id => principalOf({ id, source: 'session' });
module.exports = { asUser };
