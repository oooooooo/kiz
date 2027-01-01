// The production kiz server on Lightsail. These tests read the synthesized CloudFormation template:
// nothing here talks to AWS.
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import cdk from "aws-cdk-lib";
import assertions from "aws-cdk-lib/assertions";
import { describe, expect, it } from "vitest";
import { LightsailStack, PUBLIC_KEY_PATTERN } from "../lib/lightsail-stack.ts";

const { Template } = assertions;

type Port = {
	FromPort: number;
	ToPort: number;
	Cidrs?: unknown;
	Ipv6Cidrs?: unknown;
	CidrListAliases?: string[];
};
type MaybePort = Port | { "Fn::If": [string, Port, unknown] };
type Cfn = {
	Resources: Record<
		string,
		{ Type: string; Properties: Record<string, unknown> }
	>;
	Parameters: Record<string, { Default?: string; AllowedValues?: string[] }>;
	Conditions: Record<string, unknown>;
	Outputs: Record<string, unknown>;
};

function synth() {
	const app = new cdk.App();
	const stack = new LightsailStack(app, "kiz-lightsail", {
		env: { region: "ap-northeast-1" },
	});
	const template = Template.fromStack(stack);
	return { stack, template, json: template.toJSON() as Cfn };
}

function instance(json: Cfn) {
	const found = Object.values(json.Resources).find(
		(r) => r.Type === "AWS::Lightsail::Instance",
	);
	if (!found) throw new Error("no Lightsail instance in the template");
	return found.Properties;
}

// the launch script as CloudFormation sends it, with ${PublicKey} left in (Fn::Sub [text, vars])
function userData(json: Cfn): string {
	const sub = (instance(json).UserData as { "Fn::Sub": [string, unknown] })[
		"Fn::Sub"
	];
	return sub[0];
}

const DEV_KEY =
	"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
const SPARE_KEY =
	"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBACKUPBACKUPBACKUPBACKUPBACKUPBACKUPBACKUP0";

// the launch script as the instance gets it: the keys filled in, as CloudFormation does
function filledUserData(json: Cfn): string {
	return userData(json)
		.replaceAll(
			// biome-ignore lint/suspicious/noTemplateCurlyInString: the placeholder CloudFormation fills in
			"${PublicKey}",
			DEV_KEY,
		)
		.replaceAll(
			// biome-ignore lint/suspicious/noTemplateCurlyInString: the placeholder CloudFormation fills in
			"${BackupPublicKey}",
			SPARE_KEY,
		);
}

// steps that print what the developer still has after the launch script, one line each: both keys exactly,
// and the owner and mode sshd's StrictModes asks for (a wrong one locks both keys out)
const KEYS_KEPT = [
	`printf '%s kiz-dev\\n%s kiz-backup\\n' '${DEV_KEY}' '${SPARE_KEY}' | cmp -s - /home/ubuntu/.ssh/authorized_keys && echo 'keys: both, nothing else' || echo 'keys: changed'`,
	"stat -c 'keys: %U:%G %a %n' /home/ubuntu/.ssh /home/ubuntu/.ssh/authorized_keys",
];
const KEYS_KEPT_OUT = [
	"keys: both, nothing else",
	"keys: ubuntu:ubuntu 700 /home/ubuntu/.ssh",
	"keys: ubuntu:ubuntu 600 /home/ubuntu/.ssh/authorized_keys",
];

// steps run in the Ubuntu 24.04 the instance starts from (versions.env's UBUNTU_TARGET_TEST_IMAGE), with
// openssh-server as the package installs it and the launch script at /tmp/user-data. No systemd in a container:
// the script's restart prints "restarted" instead, and keeps the root login the restarted sshd would run with in
// /tmp/at-restart
function inUbuntu(steps: string[]) {
	const image = readFileSync(
		new URL("../../versions.env", import.meta.url),
		"utf8",
	).match(/^UBUNTU_TARGET_TEST_IMAGE=(.+)$/m)?.[1];
	if (!image) throw new Error("no UBUNTU_TARGET_TEST_IMAGE in versions.env");
	const script = filledUserData(synth().json).replace(
		/^systemctl restart ssh$/m,
		"echo restarted && sshd -T | grep -i '^permitrootlogin' > /tmp/at-restart",
	);
	const run = [
		"apt-get update -qq >/dev/null",
		"DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends openssh-server >/dev/null",
		'printf "%s" "$KIZ_USER_DATA" > /tmp/user-data',
		...steps,
	].join("\n");
	const r = spawnSync(
		"docker",
		["run", "--rm", "-e", "KIZ_USER_DATA", image, "bash", "-c", run],
		{
			encoding: "utf8",
			env: { ...process.env, KIZ_USER_DATA: script },
			timeout: 300_000,
		},
	);
	if (r.error) throw new Error(`docker is needed for this test: ${r.error}`);
	return r;
}

function rawPorts(json: Cfn): MaybePort[] {
	return (instance(json).Networking as { Ports: MaybePort[] }).Ports;
}

// conditional ports are Fn::If [condition, port, AWS::NoValue]: [condition or "", port]
function ports(json: Cfn): [string, Port][] {
	return rawPorts(json).map((p) =>
		"Fn::If" in p ? [p["Fn::If"][0], p["Fn::If"][1]] : ["", p],
	);
}

describe("production Lightsail", () => {
	it("never opens a port to the whole internet", () => {
		for (const [, p] of ports(synth().json)) {
			expect(p.Ipv6Cidrs).toEqual([]);
			expect(p.Cidrs).toBeDefined(); // a port without Cidrs may mean "everyone"
			expect(JSON.stringify(p.Cidrs)).not.toContain("0.0.0.0/0");
		}
	});

	it("allows SSH only from the given IPs, not from the Lightsail console's browser SSH", () => {
		const ssh = ports(synth().json).find(([, p]) => p.FromPort === 22);
		expect(ssh?.[0]).toBe(""); // always there
		expect(ssh?.[1].Cidrs).toEqual({ Ref: "SshCidrs" });
		expect(ssh?.[1].CidrListAliases).toBeUndefined(); // lightsail-connect: the console's address range
	});

	it("opens the agent ports only to the listed servers, and only when there are some", () => {
		const { json } = synth();
		const agent = ports(json).filter(([c]) => c === "HasAgentCidrs");
		expect(agent.map(([, p]) => [p.FromPort, p.ToPort])).toEqual([
			[1514, 1514], // no 1515: kiz server takes no enrollment (each agent has a key from kiz)
			[10051, 10051],
			[9000, 9000], // kiz's CA: each Collector's certificate and its renewal (docs/decisions.md 86.)
			[4318, 4318], // the gateway: the Collectors' values, each with its own certificate
		]);
		for (const [, p] of agent) expect(p.Cidrs).toEqual({ Ref: "AgentCidrs" });
		expect(json.Conditions.HasAgentCidrs).toBeDefined();
		expect(json.Parameters.AgentCidrs.Default).toBe("");
	});

	it("never opens 80 or 443: sharing goes out through a Cloudflare Tunnel", () => {
		const { json } = synth();
		expect(json.Parameters.Share).toBeUndefined();
		const opened = ports(json).map(([, p]) => p.FromPort);
		expect(opened).not.toContain(80);
		expect(opened).not.toContain(443);
	});

	it("keeps the instance and its static IP when the stack is deleted or the template changes", () => {
		const { template, stack } = synth();
		for (const type of [
			"AWS::Lightsail::Instance",
			"AWS::Lightsail::StaticIp",
		]) {
			template.hasResource(type, {
				DeletionPolicy: "Retain",
				UpdateReplacePolicy: "Retain",
			});
		}
		expect(stack.terminationProtection).toBe(true);
	});

	it("is 8 GB unless another size is chosen, from the general-purpose bundles only", () => {
		const { json } = synth();
		expect(json.Parameters.Bundle.Default).toBe("large_3_0");
		expect(json.Parameters.Bundle.AllowedValues).toEqual([
			"large_3_0",
			"xlarge_3_0",
			"2xlarge_3_0",
		]);
	});

	it("is Ubuntu 24.04 and tagged as kiz's", () => {
		synth().template.hasResourceProperties("AWS::Lightsail::Instance", {
			InstanceName: "kiz",
			BlueprintId: "ubuntu_24_04",
			Tags: assertions.Match.arrayWith([{ Key: "managed-by", Value: "kiz" }]),
		});
	});

	it("takes a daily snapshot unless turned off", () => {
		const { json } = synth();
		expect(json.Parameters.Snapshots.Default).toBe("on");
		expect(json.Parameters.Snapshots.AllowedValues).toEqual(["on", "off"]);
		const addOns = instance(json).AddOns as unknown[];
		expect(addOns).toEqual([
			{
				AddOnType: "AutoSnapshot",
				Status: { "Fn::If": ["SnapshotsOn", "Enabled", "Disabled"] },
				AutoSnapshotAddOnRequest: { SnapshotTimeOfDay: "18:00" },
			},
		]);
	});

	it("attaches the static IP to the instance and tells its address", () => {
		const { template, json } = synth();
		template.hasResourceProperties("AWS::Lightsail::StaticIp", {
			StaticIpName: "kiz-ip",
			AttachedTo: { Ref: "Instance" },
		});
		expect(Object.keys(json.Outputs)).toContain("StaticIpAddress");
	});

	it("needs no cdk bootstrap (no S3 bucket or admin role left in the account)", () => {
		const { json } = synth();
		expect(json.Parameters.BootstrapVersion).toBeUndefined();
		expect(JSON.stringify(json)).not.toContain("cdk-hnb659fds");
		// the CLI deploys with the caller's own credentials: no bootstrap roles to assume or hand to CloudFormation
		const app = new cdk.App();
		new LightsailStack(app, "kiz-lightsail", {
			env: { account: "123456789012", region: "ap-northeast-1" },
		});
		const artifact = app.synth().getStackByName("kiz-lightsail");
		expect(artifact.assumeRoleArn).toBeUndefined();
		expect(artifact.cloudFormationExecutionRoleArn).toBeUndefined();
	});

	it("is a script bash and sh can read", () => {
		// Lightsail may run it with its own launch script under /bin/sh: a syntax error would leave every step undone
		const script = filledUserData(synth().json);
		expect(script).not.toContain("${");
		for (const shell of ["bash", "sh"]) {
			const r = spawnSync(shell, ["-n"], { input: script, encoding: "utf8" });
			expect(r.status, `${shell}: ${r.stderr}`).toBe(0);
		}
	});

	it("only sets up SSH at first boot: no Docker, no ./kiz install as root", () => {
		const script = JSON.stringify(instance(synth().json).UserData);
		expect(script).toContain("authorized_keys");
		expect(script).not.toMatch(/docker|apt-get|kiz install|curl/);
	});

	it("fills each key from its own parameter", () => {
		const sub = (
			instance(synth().json).UserData as { "Fn::Sub": [string, unknown] }
		)["Fn::Sub"];
		expect(sub[1]).toEqual({
			PublicKey: { Ref: "PublicKey" },
			BackupPublicKey: { Ref: "BackupPublicKey" },
		});
	});

	it("lets in the developer's keys alone: not Lightsail's default key, its browser SSH, passwords or root", () => {
		const script = userData(synth().json);
		// the key file is written whole (the default key Lightsail put there goes), never appended to: the
		// developer's key and the spare one (its private key kept off the PC, for a lost key)
		// beside it first, then moved over it: a failed write leaves the old file whole
		expect(script).toMatch(
			/^printf '%s kiz-dev\\n%s kiz-backup\\n' '\$\{PublicKey\}' '\$\{BackupPublicKey\}' > "\$f\.kiz" \|\| \{ rm -f "\$f\.kiz"; exit 1; \}$/m,
		);
		expect(script).toMatch(/^mv -f "\$f\.kiz" "\$f"$/m);
		expect(script).not.toMatch(/>> "\$f/);
		// sshd takes the first value it reads: a drop-in read before /etc/ssh/sshd_config and the other drop-ins
		const dropIn = script.match(
			/^cat > \/etc\/ssh\/sshd_config\.d\/00-kiz\.conf\.kiz <<'EOF' \|\| \{ rm -f \/etc\/ssh\/sshd_config\.d\/00-kiz\.conf\.kiz; exit 1; \}\n([\s\S]*?)\nEOF\nmv -f \/etc\/ssh\/sshd_config\.d\/00-kiz\.conf\.kiz \/etc\/ssh\/sshd_config\.d\/00-kiz\.conf$/m,
		);
		expect(dropIn).not.toBeNull();
		const settings = (dropIn?.[1] ?? "")
			.split("\n")
			.filter((l) => !l.startsWith("#"));
		expect(settings).toEqual([
			"TrustedUserCAKeys none", // the certificates Lightsail signs for its browser SSH
			"PasswordAuthentication no",
			"KbdInteractiveAuthentication no",
			"PermitRootLogin no",
		]);
		expect(script.split("\n").slice(0, 2)).toEqual(["#!/bin/bash", "set -eu"]);
		// the key is in place before anything that can fail in sshd: a failure never locks the developer out
		expect(script.indexOf(' > "$f.kiz"')).toBeGreaterThan(0);
		expect(script.indexOf(' > "$f.kiz"')).toBeLessThan(
			script.indexOf("sshd_config.d"),
		);
		expect(script).toContain("rm -f /etc/ssh/lightsail_instance_ca.pub");
		// a setting sshd would refuse is taken back before sshd restarts: it must still start. /run/sshd is made
		// first (ssh.socket starts ssh.service, which makes it, only at the first connection), and a failure is
		// said where the developer sees it at the first login
		expect(script).toContain("install -d -m 755 /run/sshd");
		expect(script.indexOf("install -d -m 755 /run/sshd")).toBeLessThan(
			script.indexOf("\nif ! why=$(sshd -t "),
		);
		// only sshd's own verdict counts: its reason is taken without the disk (a full disk must not read as a refusal)
		expect(script).toMatch(/^if ! why=\$\(sshd -t 2>&1\); then$/m);
		// the note names both keys that still get in, so the developer does not take the spare one for gone
		const motd =
			script.match(
				/^\s*printf '(kiz \(sshd-refused-kiz\): sshd refused .+?)\\n' "\$why" >> \/etc\/motd \|\| true$/m,
			)?.[1] ?? "";
		expect(motd).toMatch(
			/the key of the developer and the spare key are still/i,
		);
		expect(motd).not.toMatch(/only the key of the developer is/i);
		// one line that puts the file back only if sshd takes it: ssh.service runs sshd -t first, so a restart
		// with a file sshd still refuses would leave no SSH at all. A failed restart is not undone, and fails the line
		const a = "/etc/ssh/sshd_config.d/00-kiz.conf";
		expect(motd).toContain(
			`sudo mv ${a}.refused ${a} && { sudo sshd -t || { sudo mv ${a} ${a}.refused; false; }; } && sudo systemctl restart ssh`,
		);
		expect(motd).not.toContain("TODO.md");
	});
});

describe("a new kiz server's SSH, as Wazuh's CIS check reads it", () => {
	// Wazuh 4.14's CIS Ubuntu 24.04 check 35659 ("Ensure sshd PermitRootLogin is disabled.", condition: all):
	// "c:sshd -T -> r:^permitrootlogin no" and "f:/etc/ssh/sshd_config -> r:^\\s*\\t*PermitRootLogin\\s*\\t*no".
	// A drop-in alone passes the first and fails the second: every new kiz server showed the High card
	// "SSH で root がログインできる" while root could not log in (2026-12-26).
	const rule1 = 'sshd -T | grep -E "^permitrootlogin no" && echo "rule 1 ok"';
	const rule2 =
		"grep -P '^\\s*\\t*PermitRootLogin\\s*\\t*no' /etc/ssh/sshd_config && echo 'rule 2 ok'";

	// the package's sshd_config, and one where root login was turned on in sshd_config and in a drop-in read before
	// kiz's. By bash and by sh: Lightsail may run the script under /bin/sh with its own
	it.each([
		["bash", "the package's sshd_config", "true"],
		["sh", "the package's sshd_config", "true"],
		[
			"bash",
			"root login turned on in sshd_config and in an earlier drop-in",
			"echo 'PermitRootLogin yes' >> /etc/ssh/sshd_config && mkdir -p /etc/ssh/sshd_config.d && echo 'PermitRootLogin yes' > /etc/ssh/sshd_config.d/00-a.conf",
		],
	])(
		"passes the root login check on Ubuntu 24.04 (%s, %s)",
		(shell, _what, before) => {
			const r = inUbuntu([
				"set -eu",
				"id ubuntu >/dev/null",
				before,
				`${shell} /tmp/user-data`,
				// the sshd the script restarted keeps root out, not only the files read again afterwards
				'echo "at restart: $(cat /tmp/at-restart)"',
				rule1,
				rule2,
				// and what the server must keep: no password
				"sshd -T | grep -E '^(passwordauthentication|kbdinteractiveauthentication) no$' | wc -l",
			]);
			expect(r.stdout, r.stderr).toContain("restarted");
			expect(r.stdout.split("\n"), r.stderr).toContain(
				"at restart: permitrootlogin no",
			);
			expect(r.stdout, r.stderr).not.toContain("permitrootlogin yes");
			expect(r.stdout, r.stderr).toContain("rule 1 ok");
			expect(r.stdout, r.stderr).toContain("rule 2 ok");
			expect(r.stdout.trim().split("\n").at(-1)).toBe("2");
			expect(r.status, r.stderr).toBe(0);
		},
		320_000,
	);

	// a sed that fails, as on a full disk: found first on the script's PATH
	const failingSed =
		"printf '#!/bin/sh\\nexit 4\\n' > /usr/local/bin/sed && chmod +x /usr/local/bin/sed";
	const cases: [string, string, boolean][] = [
		["the sshd_config edit fails", failingSed, true],
		// a full disk can fail the note too: the script still goes on
		[
			"the sshd_config edit and the note both fail",
			`${failingSed} && rm -f /etc/motd && mkdir /etc/motd`,
			false,
		],
		// a full disk (or no inode left) cannot take the file for sshd's reason: sshd itself still takes kiz's drop-in
		[
			"the file for sshd's reason cannot be made",
			"mkdir /etc/ssh/kiz-sshd-refused.txt",
			false,
		],
	];
	it.each(
		cases.flatMap(([what, before, note]) =>
			["bash", "sh"].map((shell) => [what, shell, before, note] as const),
		),
	)(
		"still restarts sshd with kiz's drop-in when %s (%s), keeps both keys, and says so at the first login when it can",
		(_what, shell, before, note) => {
			const r = inUbuntu([
				"set -u",
				before,
				`${shell} /tmp/user-data; echo "exit $?"`,
				'echo "at restart: $(cat /tmp/at-restart)"',
				"test -f /etc/ssh/sshd_config.d/00-kiz.conf && echo 'drop-in kept'",
				...KEYS_KEPT,
				"grep -q '^kiz (ssh-root-line): ' /etc/motd 2>/dev/null && echo 'note' || echo 'no note'",
			]);
			expect(r.stdout.trim().split("\n"), r.stderr).toEqual([
				"restarted",
				"exit 0",
				"at restart: permitrootlogin no",
				"drop-in kept",
				...KEYS_KEPT_OUT,
				note ? "note" : "no note",
			]);
		},
		320_000,
	);

	// an sshd that refuses kiz's drop-in (as one that does not know a setting would) and takes the rest
	const sshdRefusingKiz = [
		"cat > /usr/local/bin/sshd <<'EOF'",
		"#!/bin/sh",
		'if [ "$#" -gt 0 ] && [ "$1" = -t ] && [ -e /etc/ssh/sshd_config.d/00-kiz.conf ]; then',
		"  echo '/etc/ssh/sshd_config.d/00-kiz.conf: line 2: Bad configuration option: TrustedUserCAKeys' >&2",
		"  exit 255",
		"fi",
		'exec /usr/sbin/sshd "$@"',
		"EOF",
		"chmod +x /usr/local/bin/sshd",
	].join("\n");
	const noReasonFile = "mkdir /etc/ssh/kiz-sshd-refused.txt";
	const otherFileRefused =
		"mkdir -p /etc/ssh/sshd_config.d && echo 'Bogus yes' > /etc/ssh/sshd_config.d/99-a.conf";
	// [what, before, how the script runs, drop-in, reason, note, what sshd said]
	const refusals: [string, string, string, string, string, RegExp][] = [
		[
			"sshd refuses kiz's drop-in",
			sshdRefusingKiz,
			"",
			"drop-in: aside",
			"reason: in the file",
			/^kiz \(sshd-refused-kiz\): sshd refused \/etc\/ssh\/sshd_config\.d\/00-kiz\.conf, .* Why: \/etc\/ssh\/kiz-sshd-refused\.txt\. /m,
		],
		// a full disk: the reason goes into the note itself
		[
			"sshd refuses kiz's drop-in and the file for the reason cannot be made",
			`${sshdRefusingKiz}\n${noReasonFile}`,
			"",
			"drop-in: aside",
			"reason: no file",
			/^kiz \(sshd-refused-kiz\): sshd refused .* Why: \/etc\/ssh\/sshd_config\.d\/00-kiz\.conf: line 2: Bad configuration option: TrustedUserCAKeys\. /m,
		],
		// the error output cannot be written either: the rest still happens
		[
			"sshd refuses kiz's drop-in and the error output cannot be written",
			sshdRefusingKiz,
			" 2>/dev/full",
			"drop-in: aside",
			"reason: in the file",
			/^kiz \(sshd-refused-kiz\): sshd refused .* Why: \/etc\/ssh\/kiz-sshd-refused\.txt\. /m,
		],
		// another file's error: moving kiz's drop-in aside would fix nothing and drop kiz's settings
		[
			"sshd refuses another drop-in",
			otherFileRefused,
			"",
			"drop-in: kept",
			"reason: in the file",
			/^kiz \(sshd-refuses\): sshd refuses the SSH settings even without \/etc\/ssh\/sshd_config\.d\/00-kiz\.conf, so kiz did not restart sshd\. .* Why: \/etc\/ssh\/kiz-sshd-refused\.txt\. /m,
		],
	];
	it.each(
		refusals.flatMap(([what, ...rest]) =>
			["bash", "sh"].map((shell) => [what, shell, ...rest] as const),
		),
	)(
		"does not restart sshd when %s (%s), keeps both keys, and says why at the first login",
		(_what, shell, before, redirect, dropIn, reason, note) => {
			const d = "/etc/ssh/sshd_config.d/00-kiz.conf";
			const r = inUbuntu([
				"set -u",
				before,
				`${shell} /tmp/user-data${redirect}; echo "exit $?"`,
				`if test -f ${d}.refused && test ! -e ${d}; then echo 'drop-in: aside'; elif test -f ${d} && test ! -e ${d}.refused; then echo 'drop-in: kept'; else echo 'drop-in: lost'; fi`,
				"r=/etc/ssh/kiz-sshd-refused.txt; if test -d $r; then echo 'reason: no file'; elif grep -q 'Bad configuration option' $r; then echo 'reason: in the file'; else echo 'reason: wrong'; fi",
				...KEYS_KEPT,
				"cat /etc/motd",
			]);
			const out = r.stdout.trim().split("\n");
			expect(out.slice(0, 6), r.stderr).toEqual([
				"exit 1",
				dropIn,
				reason,
				...KEYS_KEPT_OUT,
			]);
			expect(r.stdout).toMatch(note);
			if (!redirect)
				expect(r.stderr).toContain("kiz: sshd -t: /etc/ssh/sshd_config.d/");
		},
		320_000,
	);

	// a cat that stops half-way, as on a full disk: sshd must never find half of kiz's settings
	it.each(["bash", "sh"])(
		"leaves no half-written drop-in when it cannot be written (%s)",
		(shell) => {
			const r = inUbuntu([
				"set -u",
				"printf '#!/bin/sh\\nhead -c 30\\nexit 1\\n' > /usr/local/bin/cat && chmod +x /usr/local/bin/cat",
				`${shell} /tmp/user-data; echo "exit $?"`,
				"ls /etc/ssh/sshd_config.d",
				"install -d -m 755 /run/sshd && sshd -t && echo 'sshd takes the settings'",
				...KEYS_KEPT,
			]);
			expect(r.stdout.trim().split("\n"), r.stderr).toEqual([
				"exit 1",
				"sshd takes the settings",
				...KEYS_KEPT_OUT,
			]);
		},
		320_000,
	);

	// sshd refuses once (a host key still being made, say) and then takes everything: kiz's settings are not
	// taken for the cause, and sshd restarts with them
	it.each(["bash", "sh"])(
		"restarts sshd with kiz's drop-in when sshd refused only once (%s)",
		(shell) => {
			const r = inUbuntu([
				"set -u",
				"cat > /usr/local/bin/sshd <<'EOF'",
				"#!/bin/sh",
				'if [ "$#" -gt 0 ] && [ "$1" = -t ] && [ ! -e /tmp/sshd-refused-once ]; then',
				"  : > /tmp/sshd-refused-once",
				"  echo 'sshd: no hostkeys available -- exiting.' >&2",
				"  exit 1",
				"fi",
				'exec /usr/sbin/sshd "$@"',
				"EOF",
				"chmod +x /usr/local/bin/sshd",
				`${shell} /tmp/user-data; echo "exit $?"`,
				'echo "at restart: $(cat /tmp/at-restart)"',
				"ls /etc/ssh/sshd_config.d",
				...KEYS_KEPT,
			]);
			expect(r.stdout.trim().split("\n"), r.stderr).toEqual([
				"restarted",
				"exit 0",
				"at restart: permitrootlogin no",
				"00-kiz.conf",
				...KEYS_KEPT_OUT,
			]);
		},
		320_000,
	);

	// an sshd that answers each sshd -t in turn from the list (then takes everything): ok, or the error it prints
	const sshdAnswering = (answers: string[]) =>
		[
			"cat > /usr/local/bin/sshd <<'EOF'",
			"#!/bin/sh",
			'if [ "$#" -gt 0 ] && [ "$1" = -t ]; then',
			"  n=$(cat /tmp/sshd-calls 2>/dev/null || echo 0); n=$((n + 1)); echo $n > /tmp/sshd-calls",
			'  case "$n" in',
			...answers.map((a, i) =>
				a === "ok"
					? `    ${i + 1}) exit 0 ;;`
					: a === "killed"
						? `    ${i + 1}) kill -TERM $PPID; sleep 1; exit 0 ;;`
						: `    ${i + 1}) echo '${a}' >&2; exit 255 ;;`,
			),
			"  esac",
			"fi",
			'exec /usr/sbin/sshd "$@"',
			"EOF",
			"chmod +x /usr/local/bin/sshd",
		].join("\n");

	// the check that decides is the one the developer reads about: the first error has passed, another has come
	it.each(["bash", "sh"])(
		"says what sshd refuses at the last check, not what it refused at first (%s)",
		(shell) => {
			const r = inUbuntu([
				"set -u",
				sshdAnswering([
					"sshd: no hostkeys available -- exiting.",
					"ok",
					"/etc/ssh/sshd_config.d/00-kiz.conf: line 2: Bad configuration option: TrustedUserCAKeys",
				]),
				`${shell} /tmp/user-data; echo "exit $?"`,
				"ls /etc/ssh/sshd_config.d",
				"cat /etc/ssh/kiz-sshd-refused.txt",
			]);
			expect(r.stdout.trim().split("\n"), r.stderr).toEqual([
				"exit 1",
				"00-kiz.conf.refused",
				"/etc/ssh/sshd_config.d/00-kiz.conf: line 2: Bad configuration option: TrustedUserCAKeys",
			]);
		},
		320_000,
	);

	// stopped while kiz's drop-in is out of the way for the check (shutdown, say): it is put back, not lost
	it.each(["bash", "sh"])(
		"puts kiz's drop-in back when stopped during the check without it (%s)",
		(shell) => {
			const r = inUbuntu([
				"set -u",
				sshdAnswering(["sshd: no hostkeys available -- exiting.", "killed"]),
				`${shell} /tmp/user-data; echo "exit $?"`,
				"ls /etc/ssh/sshd_config.d",
				...KEYS_KEPT,
			]);
			const out = r.stdout.trim().split("\n");
			expect(out[0], r.stderr).not.toBe("exit 0");
			expect(out.slice(1), r.stderr).toEqual(["00-kiz.conf", ...KEYS_KEPT_OUT]);
		},
		320_000,
	);

	// a refused drop-in says only what is so: sshd does not read kiz's settings, and nothing about root login or
	// Lightsail's certificate (sshd_config's first line and the removed CA file may still keep those out)
	it("says only that sshd does not read kiz's settings when it refuses kiz's drop-in", () => {
		const script = userData(synth().json);
		const note =
			script.match(
				/^\s*printf '(kiz \(sshd-refused-kiz\): .+?)\\n' "\$why"/m,
			)?.[1] ?? "";
		expect(note).toContain(
			"so sshd does not read the settings in it (TrustedUserCAKeys none, PasswordAuthentication no, KbdInteractiveAuthentication no, PermitRootLogin no)",
		);
		expect(note).not.toMatch(/not in effect|no root|Lightsail certificate/);
	});

	// the line each note gives, run as the developer would once the cause is fixed: it takes the note away, and
	// only kiz's (sudo and systemctl stand in: the container has neither)
	const stubs = [
		"printf '#!/bin/sh\\nexec \"$@\"\\n' > /usr/local/bin/sudo && chmod +x /usr/local/bin/sudo",
		"printf '#!/bin/sh\\necho \"systemctl $*\"\\n' > /usr/local/bin/systemctl && chmod +x /usr/local/bin/systemctl",
		"echo 'Welcome (not kiz)' > /etc/motd",
	];
	it.each([
		["the sshd_config edit failed", failingSed, "rm /usr/local/bin/sed"],
		["sshd refused kiz's drop-in", sshdRefusingKiz, "rm /usr/local/bin/sshd"],
		[
			"sshd refused another drop-in",
			otherFileRefused,
			"rm /etc/ssh/sshd_config.d/99-a.conf",
		],
	])(
		"takes kiz's note away once the line it gives passes (%s)",
		(_what, before, fixed) => {
			const r = inUbuntu([
				"set -u",
				...stubs,
				before,
				'bash /tmp/user-data; echo "exit $?"',
				fixed,
				"grep -c '^kiz (' /etc/motd",
				"cmd=$(grep '^kiz (' /etc/motd | sed 's/.*(this note goes once [^)]*): //')",
				'sh -c "$cmd" >/dev/null; echo "repair $?"',
				"cat /etc/motd",
				"test -e /etc/ssh/kiz-sshd-refused.txt && echo 'reason file left' || echo 'reason file gone'",
				"test -f /etc/ssh/sshd_config.d/00-kiz.conf && echo 'drop-in in place'",
				"head -1 /etc/ssh/sshd_config",
			]);
			// what the launch script itself printed (its exit, the stand-in restart) is checked elsewhere
			const out = r.stdout
				.trim()
				.split("\n")
				.filter((l) => l !== "restarted" && !l.startsWith("exit "));
			expect(out, r.stderr).toEqual([
				"1",
				"repair 0",
				"Welcome (not kiz)",
				"reason file gone",
				"drop-in in place",
				"PermitRootLogin no",
			]);
		},
		320_000,
	);

	// a full disk at the very first write: the file Lightsail wrote stays whole, nothing half-written is left
	it.each(["bash", "sh"])(
		"leaves authorized_keys whole when the keys cannot be written (%s)",
		(shell) => {
			const r = inUbuntu([
				"set -u",
				"install -d -m 700 -o ubuntu -g ubuntu /home/ubuntu/.ssh",
				"echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILIGHTSAIL lightsail' > /home/ubuntu/.ssh/authorized_keys",
				`(trap '' XFSZ; ulimit -f 0; ${shell} /tmp/user-data); echo "exit $?"`,
				"cat /home/ubuntu/.ssh/authorized_keys",
				"ls /home/ubuntu/.ssh",
			]);
			expect(r.stdout.trim().split("\n"), r.stderr).toEqual([
				"exit 1",
				"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILIGHTSAIL lightsail",
				"authorized_keys",
			]);
		},
		320_000,
	);

	it("writes the line before sshd checks and restarts, so the restarted sshd runs with it; a failed edit holds nothing back, and is told", () => {
		const script = userData(synth().json);
		const line = "sed -i '1i PermitRootLogin no' /etc/ssh/sshd_config";
		expect(script.split(line)).toHaveLength(2);
		expect(script.indexOf(line)).toBeGreaterThan(0);
		expect(script.indexOf(line)).toBeLessThan(
			script.indexOf("\nif ! why=$(sshd -t "),
		);
		expect(script.indexOf("\nif ! why=$(sshd -t ")).toBeLessThan(
			script.indexOf("\nsystemctl restart ssh\n"),
		);
		// said where the developer looks at the first login, with the line that adds it, and the script goes on
		const note = script.match(
			/^sed -i '1i PermitRootLogin no' \/etc\/ssh\/sshd_config \|\| \{ echo '(.+)' >> \/etc\/motd \|\| true; \}$/m,
		)?.[1];
		// it claims nothing it did not check: a drop-in read before kiz's could turn root login on
		expect(note).not.toContain("root still cannot log in");
		// one line that adds it, lets sshd check it, gives it to the running sshd (sshd -T reads the files, not
		// the running sshd: without the reload the check would pass while root could still log in), then checks
		expect(note).toContain(
			'sudo sed -i "1i PermitRootLogin no" /etc/ssh/sshd_config && sudo sshd -t && sudo systemctl reload ssh && sudo sshd -T | grep -x "permitrootlogin no"',
		);
	});
});

describe("the spare key", () => {
	it("is asked for like the developer's key, and checked the same way", () => {
		const p = synth().json.Parameters.BackupPublicKey as unknown as {
			AllowedPattern?: string;
		};
		expect(p).toBeDefined();
		expect(p.AllowedPattern).toBe(PUBLIC_KEY_PATTERN);
	});
});

describe("the public key", () => {
	const re = new RegExp(PUBLIC_KEY_PATTERN);
	it("takes the usual key types without a comment", () => {
		expect(
			re.test(
				"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
			),
		).toBe(true);
		expect(re.test("ecdsa-sha2-nistp256 AAAAE2VjZHNh+/=")).toBe(true);
		expect(re.test("ssh-rsa AAAAB3NzaC1yc2E=")).toBe(true);
	});
	it("refuses anything that could break out of the launch script", () => {
		for (const bad of [
			"ssh-ed25519 AAAA' ; rm -rf / ; '",
			"ssh-ed25519 AAAA user@pc",
			"ssh-ed25519 AAAA\nssh-rsa BBBB",
			"ssh-dss AAAA",
			"",
		]) {
			expect(re.test(bad), bad).toBe(false);
		}
	});
});
