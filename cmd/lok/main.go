package main

import (
	"context"
	"os"

	"github.com/MrZeack/lok/internal/cli"
)

func main() {
	app := cli.NewDefaultApp()
	os.Exit(app.Run(context.Background(), os.Args[1:]))
}
