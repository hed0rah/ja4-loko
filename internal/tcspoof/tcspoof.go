// Package tcspoof loads the JA4T egress rewriter, sets its target fingerprint from
// an OS profile, and attaches it to an interface's egress path. Phase A forges the
// window and the MSS/window-scale option values; it does not reorder options.
package tcspoof

import (
	"fmt"
	"net"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"

	"github.com/hed0rah/ja4-loko/internal/ja4"
)

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go@v0.15.0 -cc clang -cflags "-O2 -g -Wall -D__TARGET_ARCH_x86 -I/usr/include/x86_64-linux-gnu" -target bpfel -go-package tcspoof -type ja4t_target ja4tspoof ../../spoof/tcp/ja4t_spoof.bpf.c

// Rewriter owns the loaded objects and the TCX egress attachment.
type Rewriter struct {
	objs ja4tspoofObjects
	lnk  link.Link
}

// Attach loads the rewriter, writes the target, and attaches to iface egress via
// TCX (kernel 6.6+). Requires CAP_BPF + CAP_NET_ADMIN (root). If fullOrder is true
// the rewriter replaces the whole option region (Phase B, forges option order by
// resizing the segment); otherwise it rewrites window/mss/wscale values only
// (Phase A).
func Attach(iface string, target ja4.TCPParams, fullOrder bool) (*Rewriter, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock: %w", err)
	}
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, fmt.Errorf("interface %q: %w", iface, err)
	}

	r := &Rewriter{}
	if err := loadJa4tspoofObjects(&r.objs, nil); err != nil {
		return nil, fmt.Errorf("load bpf objects: %w", err)
	}
	if err := r.SetTarget(target, fullOrder); err != nil {
		_ = r.objs.Close()
		return nil, err
	}
	lnk, err := link.AttachTCX(link.TCXOptions{
		Program:   r.objs.TcJa4tSpoof,
		Attach:    ebpf.AttachTCXEgress,
		Interface: ifi.Index,
	})
	if err != nil {
		_ = r.objs.Close()
		return nil, fmt.Errorf("attach tcx egress to %s: %w", iface, err)
	}
	r.lnk = lnk
	return r, nil
}

// SetTarget updates the fingerprint the rewriter imprints. With fullOrder, the full
// option template (built from p's option kinds) is written so the rewriter forges
// the option order too (Phase B); otherwise only window/mss/wscale are forged and
// the host's option order is kept (Phase A).
func (r *Rewriter) SetTarget(p ja4.TCPParams, fullOrder bool) error {
	t := ja4tspoofJa4tTarget{Window: p.Window, Mss: p.MSS, Wscale: p.WScale}
	if fullOrder {
		opts, err := ja4.BuildTCPOptions(p)
		if err != nil {
			return err
		}
		if len(opts) > len(t.Opts) {
			return fmt.Errorf("option template %d bytes exceeds %d", len(opts), len(t.Opts))
		}
		copy(t.Opts[:], opts)
		t.OptsLen = uint8(len(opts))
	}
	var key uint32
	return r.objs.Ja4tTargetMap.Update(key, &t, ebpf.UpdateAny)
}

// Close detaches the program and frees the eBPF objects.
func (r *Rewriter) Close() error {
	if r.lnk != nil {
		_ = r.lnk.Close()
	}
	return r.objs.Close()
}
