// The Agentic Batch Changes prompt for a CVE a dependency upgrade can fix.
// Shared by the homepage's Prompt dialog and the Markdown Worker (worker/markdown.js),
// so the two never drift apart. It defines one global, fixPrompt(row).
{
  // Where each ecosystem declares a dependency, and how to force a transitive one.
  const ECO = {
    npm: ['package.json and its lockfile (package-lock.json, yarn.lock, or pnpm-lock.yaml)', 'npm overrides, Yarn resolutions, or pnpm.overrides'],
    PyPI: ['requirements files, pyproject.toml, setup.cfg or setup.py, and lockfiles such as poetry.lock, uv.lock, or Pipfile.lock', 'a constraint or a direct pin'],
    Maven: ['pom.xml files and Gradle builds (build.gradle, build.gradle.kts, and version catalogs)', 'a dependencyManagement entry or a Gradle constraint'],
    Go: ['go.mod and go.sum, then run go mod tidy', 'a direct require in go.mod'],
    Cargo: ['Cargo.toml and Cargo.lock', 'cargo update --precise'],
    RubyGems: ['the Gemfile and Gemfile.lock', 'a direct entry in the Gemfile'],
    Composer: ['composer.json and composer.lock', 'a direct requirement in composer.json'],
    NuGet: ['project files (*.csproj, Directory.Packages.props, packages.config)', 'a direct PackageReference'],
    Hex: ['mix.exs and mix.lock', 'a dependency with override: true in mix.exs']
  };

  // A prompt for Agentic Batch Changes: the outcome, where to look, and how to roll it out.
  globalThis.fixPrompt = function fixPrompt(r) {
    const { eco, name, fixed } = r.pkg;
    const target = fixed.length === 1 ? `${fixed[0]} or later`
      : `the patched release for its version line (${fixed.join(', ')}) or later`;
    const what = `${r.id} (${r.cwe_name || r.cwe || 'vulnerability'}, CVSS ${r.cvss != null ? r.cvss.toFixed(1) : 'unscored'})`;
    const advisory = r.fix_url && /^https?:\/\//.test(r.fix_url) ? r.fix_url : `https://www.cve.org/CVERecord?id=${r.id}`;
    const stdlib = eco === 'Go' && !name.split('/')[0].includes('.');
    const lines = stdlib ? [
      `Fix ${what} in the Go standard library (${name}).`, '', r.description || '', '',
      `Across all our repositories, upgrade Go to ${target} in every Go project built with an affected release.`, '',
      '- Update the go and toolchain directives in go.mod, Go versions in CI workflows, and golang base images in Dockerfiles.',
      "- Run go mod tidy and the project's tests.",
      '- Skip projects already on a fixed release.', '',
      `Title each changeset "Fix ${r.id}: upgrade Go" and link ${advisory} in the description. Publish drafts so I can see CI.`
    ] : [
      `Fix ${what} in the ${eco} package ${name}.`, '', r.description || '', '',
      `Across all our repositories, find every project that depends on ${name}, directly or transitively, at a version affected by ${r.id}, and upgrade it to ${target}.`, '',
      `- Update ${ECO[eco][0]}.`,
      `- For a transitive dependency, upgrade the package that pulls it in. If no release of that package has the fix, force the fixed version with ${ECO[eco][1]}.`,
      '- If the upgrade crosses a major version, read the changelog and fix breaking API changes in the calling code.',
      "- Skip projects already on a fixed version, and don't touch vendored or generated code.", '',
      `Title each changeset "Fix ${r.id}: upgrade ${name}" and link ${advisory} in the description. Publish drafts so I can see CI.`
    ];
    return lines.join('\n');
  };
}
