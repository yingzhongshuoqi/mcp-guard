//go:build !windows

package main

func defaultDetectExplorerDoubleClick() bool {
	return false
}

func defaultOpenBrowserExplorer(rawURL string) error {
	return openURLInBrowser(rawURL)
}
