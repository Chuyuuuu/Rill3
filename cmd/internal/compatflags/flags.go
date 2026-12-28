package compatflags

import (
	"flag"
	"log"
)

// Parse 沿用命令原有的帮助和参数绑定，仅在解析时兼容旧启动脚本。
func Parse(visible *flag.FlagSet, args []string) *flag.FlagSet {
	fs := flag.NewFlagSet(visible.Name(), flag.ExitOnError)
	fs.SetOutput(visible.Output())
	fs.Usage = visible.Usage
	visible.VisitAll(func(f *flag.Flag) {
		fs.Var(f.Value, f.Name, f.Usage)
	})
	fs.Float64("fec-min", 0, "")
	fs.Bool("no-fec", false, "")
	_ = fs.Parse(args)
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "fec-min", "no-fec":
			log.Printf("-%s is deprecated and ignored", f.Name)
		}
	})
	return fs
}
