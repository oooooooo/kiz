// The production kiz server: one Lightsail instance and its static IP.
// Run through ./dev lightsail deploy | allow-ip (scripts/dev-lightsail.sh), never by ./kiz.
// What this creates is decided in docs/decisions.md, 44-57.
import cdk from "aws-cdk-lib";
import lightsail from "aws-cdk-lib/aws-lightsail";
import type { Construct } from "constructs";

// One key per line, no comment: the key goes into the launch script, so nothing that a shell would read
export const PUBLIC_KEY_PATTERN =
	"^(ssh-ed25519|ecdsa-sha2-nistp(256|384|521)|ssh-rsa) [A-Za-z0-9+/]+={0,3}$";

// 8 / 16 / 32 GB general-purpose plans with an IPv4 address (IPv6-only plans cannot reach GitHub and others)
export const BUNDLES = ["large_3_0", "xlarge_3_0", "2xlarge_3_0"];

export const INSTANCE_NAME = "kiz";
export const STATIC_IP_NAME = "kiz-ip";

export class LightsailStack extends cdk.Stack {
	constructor(scope: Construct, id: string, props: cdk.StackProps = {}) {
		// No cdk bootstrap: the template is small and has no assets, so the CLI sends it directly
		// with the caller's own credentials (no S3 bucket or admin role is left in the account; the
		// BootstraplessSynthesizer would still name the bootstrap roles). Deleting this stack needs the protection off first.
		super(scope, id, {
			...props,
			synthesizer: new cdk.LegacyStackSynthesizer(),
			terminationProtection: true,
		});

		// Parameters keep their value between deploys (cdk deploy reuses the previous ones); ./dev changes them.
		const bundle = new cdk.CfnParameter(this, "Bundle", {
			type: "String",
			default: BUNDLES[0],
			allowedValues: BUNDLES,
			description:
				"Plan. Chosen when the instance is created: changing it replaces the instance and its data",
		});
		const publicKey = new cdk.CfnParameter(this, "PublicKey", {
			type: "String",
			allowedPattern: PUBLIC_KEY_PATTERN,
			description:
				"The developer's SSH public key (type and key, no comment), added at first boot",
		});
		// Lightsail's browser SSH and default key are no way in (docs/decisions.md 47., 48.): a lost developer key
		// would lock kiz server out, so a spare key, whose private key is kept off the PC, is in from the start
		const backupKey = new cdk.CfnParameter(this, "BackupPublicKey", {
			type: "String",
			allowedPattern: PUBLIC_KEY_PATTERN,
			description:
				"A spare SSH public key (type and key, no comment), its private key kept off the PC, added at first boot",
		});
		const sshCidrs = new cdk.CfnParameter(this, "SshCidrs", {
			type: "CommaDelimitedList",
			description:
				"IPs (x.x.x.x/32) that may SSH in. Nothing else may: not the Lightsail console's browser SSH",
		});
		const agentCidrs = new cdk.CfnParameter(this, "AgentCidrs", {
			type: "CommaDelimitedList",
			default: "",
			description:
				"Servers whose agents send to kiz (Wazuh 1514, Zabbix 10051, kiz's CA 9000, the Collector's gateway 4318). Empty: the ports stay closed",
		});

		const snapshots = new cdk.CfnParameter(this, "Snapshots", {
			type: "String",
			default: "on",
			allowedValues: ["on", "off"],
			description:
				"on: a snapshot every day at 03:00 JST, the latest 7 kept (0.05 USD per GB-month)",
		});
		const snapshotsOn = new cdk.CfnCondition(this, "SnapshotsOn", {
			expression: cdk.Fn.conditionEquals(snapshots.valueAsString, "on"),
		});

		const hasAgents = new cdk.CfnCondition(this, "HasAgentCidrs", {
			expression: cdk.Fn.conditionNot(
				cdk.Fn.conditionEquals(cdk.Fn.join("", agentCidrs.valueAsList), ""),
			),
		});
		// Ports are written as CloudFormation reads them (PascalCase): values inside Fn::If are not converted.
		type Port = Record<string, unknown>;
		const when = (condition: cdk.CfnCondition, port: Port) =>
			cdk.Fn.conditionIf(condition.logicalId, port, cdk.Aws.NO_VALUE);
		const tcp = (
			from: number,
			to: number,
			cidrs: string[],
			extra: Port = {},
		): Port => ({
			FromPort: from,
			ToPort: to,
			Protocol: "tcp",
			Cidrs: cidrs,
			Ipv6Cidrs: [], // no IPv6: a port with no IPv4 or IPv6 list could mean everyone
			...extra,
		});

		// Runs once as root at first boot. It only sets up SSH: Docker and ./kiz install are the user's (kiz
		// never runs sudo). The keys were checked by PUBLIC_KEY_PATTERN. Only the developer's key and the spare one get in
		// (docs/decisions.md 47., 48.): the key file is written whole, so Lightsail's default key (its private key
		// can be downloaded from the console) goes, and sshd takes no certificate from Lightsail's CA (its browser
		// SSH), no password and no root.
		const sshd = "/etc/ssh/sshd_config.d/00-kiz.conf";
		// in kiz's drop-in, and at the top of sshd_config itself for Wazuh's CIS check (Ubuntu 24.04, 35659)
		const rootOff = "PermitRootLogin no";
		const dropIn = [
			"TrustedUserCAKeys none", // the certificates Lightsail signs for its browser SSH
			"PasswordAuthentication no",
			"KbdInteractiveAuthentication no",
			rootOff,
		];
		const refusedFile = "/etc/ssh/kiz-sshd-refused.txt";
		// What the developer reads at the first login when something went wrong. Each note starts with its own mark,
		// and the line it gives takes that note (and only it) away once the line's check passes
		const note = (mark: string, text: string, fix: string) =>
			`kiz (${mark}): ${text} (this note goes once it passes): ${fix} && sudo sed -i "/^kiz (${mark}): /d" /etc/motd`;
		const rootLineNote = note(
			"ssh-root-line",
			`could not put ${rootOff} at the top of /etc/ssh/sshd_config, so the OS configuration check shows root login as allowed. ${sshd} turns root login off unless a drop-in read before it turns it on. Add the line, let sshd check it, give it to the running sshd, and check`,
			`sudo sed -i "1i ${rootOff}" /etc/ssh/sshd_config && sudo sshd -t && sudo systemctl reload ssh && sudo sshd -T | grep -x "permitrootlogin no"`,
		);
		const keysStill =
			"The key of the developer and the spare key are still in authorized_keys.";
		// printf formats: %s is sshd's reason, or the file that holds it
		const refusedNote = note(
			"sshd-refused-kiz",
			`sshd refused ${sshd}, so sshd does not read the settings in it (${dropIn.join(", ")}). ${keysStill} Why: %s. Fix ${sshd}.refused, then`,
			`sudo mv ${sshd}.refused ${sshd} && { sudo sshd -t || { sudo mv ${sshd} ${sshd}.refused; false; }; } && sudo systemctl restart ssh && sudo rm -f ${refusedFile}`,
		);
		const otherNote = note(
			"sshd-refuses",
			`sshd refuses the SSH settings even without ${sshd}, so kiz did not restart sshd. ${keysStill} Why: %s. Fix them, then`,
			`sudo sshd -t && sudo systemctl restart ssh && sudo rm -f ${refusedFile}`,
		);
		const userData = cdk.Fn.sub(
			[
				"#!/bin/bash",
				"set -eu",
				"f=/home/ubuntu/.ssh/authorized_keys",
				"install -d -m 700 -o ubuntu -g ubuntu /home/ubuntu/.ssh",
				// written beside the file and then moved over it: a write that fails (a full disk) leaves the old file whole
				// biome-ignore lint/suspicious/noTemplateCurlyInString: CloudFormation fills ${PublicKey} in (Fn::Sub)
				"printf '%s kiz-dev\\n%s kiz-backup\\n' '${PublicKey}' '${BackupPublicKey}' > \"$f.kiz\" || { rm -f \"$f.kiz\"; exit 1; }",
				'chown ubuntu:ubuntu "$f.kiz"',
				'chmod 600 "$f.kiz"',
				'mv -f "$f.kiz" "$f"',
				// sshd takes the first value it reads: sshd_config's Include (line 12 on Ubuntu 24.04) reads this file before
				// the other drop-ins and the sshd_config lines after the Include.
				// Written beside it (outside *.conf) and moved in whole: sshd never reads half of it
				`cat > ${sshd}.kiz <<'EOF' || { rm -f ${sshd}.kiz; exit 1; }`,
				"# kiz (docs/decisions.md 47., 48.): the developer's key and the spare one only",
				...dropIn,
				"EOF",
				`mv -f ${sshd}.kiz ${sshd}`,
				"rm -f /etc/ssh/lightsail_instance_ca.pub",
				// Wazuh's CIS check (Ubuntu 24.04, 35659) also wants the line in sshd_config itself, not only sshd -T's
				// value: at its top, before Include and any Match block, as ComplianceAsCode puts it. Before the check and
				// the restart, so the restarted sshd runs with it; a failed edit (or note: a full disk) holds nothing back.
				// The note's line also gives the edit to the running sshd: sshd -T reads the files, not the running sshd
				`sed -i '1i ${rootOff}' /etc/ssh/sshd_config || { echo '${rootLineNote}' >> /etc/motd || true; }`,
				// sshd -t needs /run/sshd, which ssh.service makes only when ssh.socket first starts it.
				"install -d -m 755 /run/sshd",
				// sshd's reason is taken without the disk: a file that cannot be made (a full disk) must not read as sshd
				// refusing the settings. kiz's drop-in is the cause only if sshd takes everything without it and refuses
				// it again once it is back: another file's error, or a refusal that has passed, keeps kiz's settings.
				// Passed: sshd restarts as usual. Otherwise it is not restarted, and the reason goes to the first login
				// (in a file when it can be made, else in the note itself) and to the error output. The reason is the last
				// check's, the one that decides. Stopped while the drop-in is out of the way, the script puts it back
				"if ! why=$(sshd -t 2>&1); then",
				"\tprintf 'kiz: sshd -t: %s\\n' \"$why\" >&2 || true",
				`\ttrap 'mv -f ${sshd}.refused ${sshd}; exit 1' HUP INT TERM`,
				`\tmv ${sshd} ${sshd}.refused`,
				"\tif sshd -t >/dev/null 2>&1; then without=ok; else without=refused; fi",
				`\tmv ${sshd}.refused ${sshd}`,
				"\ttrap - HUP INT TERM",
				"\tif ! why=$(sshd -t 2>&1); then",
				`\t\tif printf '%s\\n' "$why" > ${refusedFile}; then why=${refusedFile}; fi`,
				'\t\tif [ "$without" = ok ]; then',
				`\t\t\tmv ${sshd} ${sshd}.refused`,
				`\t\t\tprintf '${refusedNote}\\n' "$why" >> /etc/motd || true`,
				"\t\telse",
				`\t\t\tprintf '${otherNote}\\n' "$why" >> /etc/motd || true`,
				"\t\tfi",
				"\t\texit 1",
				"\tfi",
				"fi",
				"systemctl restart ssh",
				"",
			].join("\n"),
			{
				PublicKey: publicKey.valueAsString,
				BackupPublicKey: backupKey.valueAsString,
			},
		);

		const instance = new lightsail.CfnInstance(this, "Instance", {
			instanceName: INSTANCE_NAME,
			blueprintId: "ubuntu_24_04",
			bundleId: bundle.valueAsString,
			availabilityZone: `${cdk.Aws.REGION}a`,
			userData,
			addOns: [
				{
					addOnType: "AutoSnapshot",
					status: cdk.Fn.conditionIf(
						snapshotsOn.logicalId,
						"Enabled",
						"Disabled",
					).toString(),
					autoSnapshotAddOnRequest: { snapshotTimeOfDay: "18:00" }, // UTC = 03:00 JST
				},
			],
			tags: [{ key: "managed-by", value: "kiz" }],
		});
		instance.addPropertyOverride("Networking.Ports", [
			tcp(22, 22, sshCidrs.valueAsList), // not lightsail-connect: no browser SSH (docs/decisions.md 47.)
			// Wazuh events only: kiz server takes no enrollment (1515); each agent connects with a key from kiz
			when(hasAgents, tcp(1514, 1514, agentCidrs.valueAsList)),
			when(hasAgents, tcp(10051, 10051, agentCidrs.valueAsList)),
			// the Collector's: kiz's CA (each one's certificate and its renewal) and the gateway (docs/decisions.md 86.)
			when(hasAgents, tcp(9000, 9000, agentCidrs.valueAsList)),
			when(hasAgents, tcp(4318, 4318, agentCidrs.valueAsList)),
		]);
		instance.applyRemovalPolicy(cdk.RemovalPolicy.RETAIN);

		// Static IPs cannot be tagged: this stack is how kiz knows it owns kiz-ip.
		const ip = new lightsail.CfnStaticIp(this, "StaticIp", {
			staticIpName: STATIC_IP_NAME,
			attachedTo: instance.ref, // Ref = the instance name; also makes CloudFormation create the instance first
		});
		ip.applyRemovalPolicy(cdk.RemovalPolicy.RETAIN);

		new cdk.CfnOutput(this, "StaticIpAddress", { value: ip.attrIpAddress });
	}
}
