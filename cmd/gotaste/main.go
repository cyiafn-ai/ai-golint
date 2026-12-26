package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/cyiafn-ai/ai-golint/internal/allow"
	"github.com/cyiafn-ai/ai-golint/internal/checks"
	"github.com/cyiafn-ai/ai-golint/internal/diff"
	"github.com/cyiafn-ai/ai-golint/internal/load"
	"github.com/cyiafn-ai/ai-golint/internal/model"
	"github.com/cyiafn-ai/ai-golint/internal/report"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	start := time.Now()

	fs := flag.NewFlagSet("gotaste", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		baseFlag      = fs.String("base", "HEAD", "git base ref or A..B commit range for diff scoping")
		commitsFlag   = fs.String("commits", "", "git commit range (A..B, A...B, or commit SHA) to analyze")
		stagedFlag    = fs.Bool("staged", false, "analyze staged changes against --base")
		modeFlag      = fs.String("mode", "auto", "diff-locality mode: auto|fix|feat|refactor")
		tierFlag      = fs.String("tier", "fast", "execution tier: fast|verify|deep|all")
		formatFlag    = fs.String("format", "agent", "output format: agent|text|json")
		binaryPkgFlag = fs.String("binary-pkg", "", "optional main package to measure binary-size delta in verify tier")
		disableFlag   = fs.String("disable", "", "comma-separated list of rule IDs to disable")
		configFlag    = fs.String("config", "", "optional path to YAML or JSON config file")
	)

	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: gotaste [flags] [dir]\n\nFlags:\n")
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 1 {
		fmt.Fprintf(stderr, "gotaste: expected at most 1 directory argument, got %d\n", fs.NArg())
		return 2
	}
	targetDir := "."
	if fs.NArg() == 1 {
		targetDir = fs.Arg(0)
	}

	mode, err := model.ParseMode(*modeFlag)
	if err != nil {
		fmt.Fprintf(stderr, "gotaste: %v\n", err)
		return 2
	}
	tier, err := model.ParseTier(*tierFlag)
	if err != nil {
		fmt.Fprintf(stderr, "gotaste: %v\n", err)
		return 2
	}
	format, err := model.ParseFormat(*formatFlag)
	if err != nil {
		fmt.Fprintf(stderr, "gotaste: %v\n", err)
		return 2
	}

	cfg := model.DefaultConfig()
	if *configFlag != "" {
		cfg, err = model.LoadConfig(*configFlag)
		if err != nil {
			fmt.Fprintf(stderr, "gotaste: %v\n", err)
			return 2
		}
	}
	if *binaryPkgFlag != "" {
		cfg.BinaryPkg = *binaryPkgFlag
	}
	if *disableFlag != "" {
		for _, r := range strings.Split(*disableFlag, ",") {
			if r = strings.TrimSpace(r); r != "" {
				cfg.Disable = append(cfg.Disable, r)
			}
		}
	}

	d, err := diff.Collect(diff.Options{
		Dir:     targetDir,
		Base:    *baseFlag,
		Commits: *commitsFlag,
		Staged:  *stagedFlag,
	})
	if err != nil {
		fmt.Fprintf(stderr, "gotaste: %v\n", err)
		return 2
	}
	defer d.Close()

	effectiveMode := mode
	if effectiveMode == model.ModeAuto {
		effectiveMode = d.ModeHint
		if effectiveMode == "" {
			effectiveMode = model.ModeFeat
		}
	}

	// Fast exit if no Go files were changed in the diff.
	if len(d.ChangedGoFiles()) == 0 {
		rep := report.Build(effectiveMode, tier, nil, time.Since(start))
		if err := report.Write(stdout, rep, format); err != nil {
			fmt.Fprintf(stderr, "gotaste: write report: %v\n", err)
			return 2
		}
		return 0
	}

	mod, err := load.Load(d.WorkDir, d)
	if err != nil {
		fmt.Fprintf(stderr, "gotaste: load packages: %v\n", err)
		return 2
	}

	// Fail with exit code 2 if any affected package has compile errors.
	var buildErrs []string
	for _, p := range mod.AffectedAll {
		for _, e := range p.Errors {
			buildErrs = append(buildErrs, fmt.Sprintf("%s: %s", p.PkgPath, e.Msg))
		}
	}
	if len(buildErrs) > 0 {
		fmt.Fprintf(stderr, "gotaste: build error(s) in affected packages:\n  %s\n", strings.Join(buildErrs, "\n  "))
		return 2
	}

	ctx := &checks.Context{
		Diff:   d,
		Mod:    mod,
		Mode:   effectiveMode,
		Tier:   tier,
		Config: cfg,
	}

	rawFindings := checks.Run(ctx)
	allowIdx := allow.ParseFiles(d)
	findings := allowIdx.Apply(rawFindings)

	rep := report.Build(effectiveMode, tier, findings, time.Since(start))
	if err := report.Write(stdout, rep, format); err != nil {
		fmt.Fprintf(stderr, "gotaste: write report: %v\n", err)
		return 2
	}
	if rep.HasUnresolved() {
		return 1
	}
	return 0
}
