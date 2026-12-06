package fingers

import (
	"context"
	"errors"
	"testing"
)

// 任务停止/暂停后，Capture 必须立刻返回 ctx 错误：不再发 preflight 请求、
// 不再创建浏览器标签页，调用方也不会把它记录成截图失败。
func TestCaptureReturnsImmediatelyWhenScanCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	// 零值 browser：取消后的 Capture 若继续走 preflight/标签页会 panic，
	// 提前返回才能通过本用例。
	var browser screenshotBrowser
	if _, err := browser.Capture(ctx, "http://example.com", nil, true); !errors.Is(err, context.Canceled) {
		t.Fatalf("Capture() error = %v, want context.Canceled", err)
	}
}

func TestScreenshotAllowed(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	if !screenshotAllowed(ctx) {
		t.Fatal("活动 context 应允许截图")
	}
	cancel()
	if screenshotAllowed(ctx) {
		t.Fatal("已取消的 context 不应允许截图")
	}
}
