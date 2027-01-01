// CDK app for kiz's machines. Run it through ./dev (never directly): ./dev shows the diff and asks first.
import cdk from "aws-cdk-lib";
import { LightsailStack } from "../lib/lightsail-stack.ts";

const app = new cdk.App();
new LightsailStack(app, "kiz-lightsail", {
	env: {
		account: process.env.CDK_DEFAULT_ACCOUNT,
		region: process.env.CDK_DEFAULT_REGION,
	},
	description:
		"kiz server (production): Lightsail instance kiz and static IP kiz-ip. Managed by ./dev lightsail",
});
app.synth();
