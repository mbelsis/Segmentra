import { Router } from 'express';

import { policyCodeRouter } from './policy-code.js';
import { policySetsRouter } from './policy-sets.js';
import { policyVersionsRouter } from './policy-versions.js';
import { policyRulesRouter } from './policy-rules.js';
import { policyRenderRouter } from './render.js';
import { templatesRouter } from './templates.js';
import { rejectNulBodies } from '../../lib/policy-editors.js';

export const policiesRouter = Router();

// PostgreSQL text cannot hold NUL: refuse such bodies with a 400 instead of a database error (only on this area's paths).
policiesRouter.use(['/policy-sets', '/policy-templates', '/policy-versions', '/policy-rules'], rejectNulBodies);

policiesRouter.use('/policy-sets', policyCodeRouter);
policiesRouter.use('/policy-sets', policySetsRouter);
policiesRouter.use('/policy-templates', templatesRouter);
policiesRouter.use('/', policyVersionsRouter);
policiesRouter.use('/', policyRulesRouter);
policiesRouter.use('/', policyRenderRouter);


