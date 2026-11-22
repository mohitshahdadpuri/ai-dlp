// The views this build of the console ships. The sidebar and router only
// offer routes that are registered here.
import * as overview from './overview.js';
import * as policies from './policies.js';
import * as editor from './editor.js';
import * as importPack from './import.js';
import * as audit from './audit.js';

export const views = { overview, policies, editor, import: importPack, audit };
export const defaultRoute = '/overview';
