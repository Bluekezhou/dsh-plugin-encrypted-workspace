package pidgate

import (
	"context"

	"github.com/hanwen/go-fuse/v2/fuse"
)

// RawFS wraps a go-fuse RawFileSystem and rejects every plaintext-bearing
// operation from callers the gate does not admit. Lifecycle operations
// (Forget, Release*, Flush, Init, OnUnmount) and attributes of the mount root
// itself stay open so mountpoint(1), df(1) and fusermount keep working.
type RawFS struct {
	fuse.RawFileSystem
	G *Gate
}

func (r *RawFS) ok(h *fuse.InHeader) bool { return r.G.Admit(h.Caller.Pid) }

func (r *RawFS) String() string { return "pidgate(" + r.RawFileSystem.String() + ")" }

func (r *RawFS) Lookup(ctx context.Context, h *fuse.InHeader, name string, out *fuse.EntryOut) fuse.Status {
	if !r.ok(h) {
		return fuse.EACCES
	}
	return r.RawFileSystem.Lookup(ctx, h, name, out)
}

func (r *RawFS) GetAttr(ctx context.Context, in *fuse.GetAttrIn, out *fuse.AttrOut) fuse.Status {
	if in.NodeId != fuse.FUSE_ROOT_ID && !r.ok(&in.InHeader) {
		return fuse.EACCES
	}
	return r.RawFileSystem.GetAttr(ctx, in, out)
}

func (r *RawFS) Statx(ctx context.Context, in *fuse.StatxIn, out *fuse.StatxOut) fuse.Status {
	if in.NodeId != fuse.FUSE_ROOT_ID && !r.ok(&in.InHeader) {
		return fuse.EACCES
	}
	return r.RawFileSystem.Statx(ctx, in, out)
}

func (r *RawFS) StatFs(ctx context.Context, h *fuse.InHeader, out *fuse.StatfsOut) fuse.Status {
	return r.RawFileSystem.StatFs(ctx, h, out)
}

func (r *RawFS) SetAttr(ctx context.Context, in *fuse.SetAttrIn, out *fuse.AttrOut) fuse.Status {
	if !r.ok(&in.InHeader) {
		return fuse.EACCES
	}
	return r.RawFileSystem.SetAttr(ctx, in, out)
}

func (r *RawFS) Mknod(ctx context.Context, in *fuse.MknodIn, name string, out *fuse.EntryOut) fuse.Status {
	if !r.ok(&in.InHeader) {
		return fuse.EACCES
	}
	return r.RawFileSystem.Mknod(ctx, in, name, out)
}

func (r *RawFS) Mkdir(ctx context.Context, in *fuse.MkdirIn, name string, out *fuse.EntryOut) fuse.Status {
	if !r.ok(&in.InHeader) {
		return fuse.EACCES
	}
	return r.RawFileSystem.Mkdir(ctx, in, name, out)
}

func (r *RawFS) Unlink(ctx context.Context, h *fuse.InHeader, name string) fuse.Status {
	if !r.ok(h) {
		return fuse.EACCES
	}
	return r.RawFileSystem.Unlink(ctx, h, name)
}

func (r *RawFS) Rmdir(ctx context.Context, h *fuse.InHeader, name string) fuse.Status {
	if !r.ok(h) {
		return fuse.EACCES
	}
	return r.RawFileSystem.Rmdir(ctx, h, name)
}

func (r *RawFS) Rename(ctx context.Context, in *fuse.RenameIn, oldName, newName string) fuse.Status {
	if !r.ok(&in.InHeader) {
		return fuse.EACCES
	}
	return r.RawFileSystem.Rename(ctx, in, oldName, newName)
}

func (r *RawFS) Link(ctx context.Context, in *fuse.LinkIn, name string, out *fuse.EntryOut) fuse.Status {
	if !r.ok(&in.InHeader) {
		return fuse.EACCES
	}
	return r.RawFileSystem.Link(ctx, in, name, out)
}

func (r *RawFS) Symlink(ctx context.Context, h *fuse.InHeader, to, name string, out *fuse.EntryOut) fuse.Status {
	if !r.ok(h) {
		return fuse.EACCES
	}
	return r.RawFileSystem.Symlink(ctx, h, to, name, out)
}

func (r *RawFS) Readlink(ctx context.Context, h *fuse.InHeader) ([]byte, fuse.Status) {
	if !r.ok(h) {
		return nil, fuse.EACCES
	}
	return r.RawFileSystem.Readlink(ctx, h)
}

func (r *RawFS) Access(ctx context.Context, in *fuse.AccessIn) fuse.Status {
	if !r.ok(&in.InHeader) {
		return fuse.EACCES
	}
	return r.RawFileSystem.Access(ctx, in)
}

func (r *RawFS) GetXAttr(ctx context.Context, h *fuse.InHeader, attr string, dest []byte) (uint32, fuse.Status) {
	if !r.ok(h) {
		return 0, fuse.EACCES
	}
	return r.RawFileSystem.GetXAttr(ctx, h, attr, dest)
}

func (r *RawFS) ListXAttr(ctx context.Context, h *fuse.InHeader, dest []byte) (uint32, fuse.Status) {
	if !r.ok(h) {
		return 0, fuse.EACCES
	}
	return r.RawFileSystem.ListXAttr(ctx, h, dest)
}

func (r *RawFS) SetXAttr(ctx context.Context, in *fuse.SetXAttrIn, attr string, data []byte) fuse.Status {
	if !r.ok(&in.InHeader) {
		return fuse.EACCES
	}
	return r.RawFileSystem.SetXAttr(ctx, in, attr, data)
}

func (r *RawFS) RemoveXAttr(ctx context.Context, h *fuse.InHeader, attr string) fuse.Status {
	if !r.ok(h) {
		return fuse.EACCES
	}
	return r.RawFileSystem.RemoveXAttr(ctx, h, attr)
}

func (r *RawFS) Create(ctx context.Context, in *fuse.CreateIn, name string, out *fuse.CreateOut) fuse.Status {
	if !r.ok(&in.InHeader) {
		return fuse.EACCES
	}
	return r.RawFileSystem.Create(ctx, in, name, out)
}

func (r *RawFS) Tmpfile(ctx context.Context, in *fuse.CreateIn, out *fuse.CreateOut) fuse.Status {
	if !r.ok(&in.InHeader) {
		return fuse.EACCES
	}
	return r.RawFileSystem.Tmpfile(ctx, in, out)
}

func (r *RawFS) Open(ctx context.Context, in *fuse.OpenIn, out *fuse.OpenOut) fuse.Status {
	if !r.ok(&in.InHeader) {
		return fuse.EACCES
	}
	return r.RawFileSystem.Open(ctx, in, out)
}

func (r *RawFS) Read(ctx context.Context, in *fuse.ReadIn, buf []byte) (fuse.ReadResult, fuse.Status) {
	if !r.ok(&in.InHeader) {
		return nil, fuse.EACCES
	}
	return r.RawFileSystem.Read(ctx, in, buf)
}

func (r *RawFS) Lseek(ctx context.Context, in *fuse.LseekIn, out *fuse.LseekOut) fuse.Status {
	if !r.ok(&in.InHeader) {
		return fuse.EACCES
	}
	return r.RawFileSystem.Lseek(ctx, in, out)
}

func (r *RawFS) GetLk(ctx context.Context, in *fuse.LkIn, out *fuse.LkOut) fuse.Status {
	if !r.ok(&in.InHeader) {
		return fuse.EACCES
	}
	return r.RawFileSystem.GetLk(ctx, in, out)
}

func (r *RawFS) SetLk(ctx context.Context, in *fuse.LkIn) fuse.Status {
	if !r.ok(&in.InHeader) {
		return fuse.EACCES
	}
	return r.RawFileSystem.SetLk(ctx, in)
}

func (r *RawFS) SetLkw(ctx context.Context, in *fuse.LkIn) fuse.Status {
	if !r.ok(&in.InHeader) {
		return fuse.EACCES
	}
	return r.RawFileSystem.SetLkw(ctx, in)
}

func (r *RawFS) Write(ctx context.Context, in *fuse.WriteIn, data []byte) (uint32, fuse.Status) {
	if !r.ok(&in.InHeader) {
		return 0, fuse.EACCES
	}
	return r.RawFileSystem.Write(ctx, in, data)
}

func (r *RawFS) Writev(ctx context.Context, in *fuse.WriteIn, data [][]byte) (uint32, fuse.Status) {
	if !r.ok(&in.InHeader) {
		return 0, fuse.EACCES
	}
	return r.RawFileSystem.Writev(ctx, in, data)
}

func (r *RawFS) CopyFileRange(ctx context.Context, in *fuse.CopyFileRangeIn) (uint32, fuse.Status) {
	if !r.ok(&in.InHeader) {
		return 0, fuse.EACCES
	}
	return r.RawFileSystem.CopyFileRange(ctx, in)
}

func (r *RawFS) Ioctl(ctx context.Context, in *fuse.IoctlIn, inbuf []byte, out *fuse.IoctlOut, outbuf []byte) fuse.Status {
	if !r.ok(&in.InHeader) {
		return fuse.EACCES
	}
	return r.RawFileSystem.Ioctl(ctx, in, inbuf, out, outbuf)
}

func (r *RawFS) Fsync(ctx context.Context, in *fuse.FsyncIn) fuse.Status {
	if !r.ok(&in.InHeader) {
		return fuse.EACCES
	}
	return r.RawFileSystem.Fsync(ctx, in)
}

func (r *RawFS) Fallocate(ctx context.Context, in *fuse.FallocateIn) fuse.Status {
	if !r.ok(&in.InHeader) {
		return fuse.EACCES
	}
	return r.RawFileSystem.Fallocate(ctx, in)
}

func (r *RawFS) OpenDir(ctx context.Context, in *fuse.OpenIn, out *fuse.OpenOut) fuse.Status {
	if !r.ok(&in.InHeader) {
		return fuse.EACCES
	}
	return r.RawFileSystem.OpenDir(ctx, in, out)
}

func (r *RawFS) ReadDir(ctx context.Context, in *fuse.ReadIn, out *fuse.DirEntryList) fuse.Status {
	if !r.ok(&in.InHeader) {
		return fuse.EACCES
	}
	return r.RawFileSystem.ReadDir(ctx, in, out)
}

func (r *RawFS) ReadDirPlus(ctx context.Context, in *fuse.ReadIn, out *fuse.DirEntryList) fuse.Status {
	if !r.ok(&in.InHeader) {
		return fuse.EACCES
	}
	return r.RawFileSystem.ReadDirPlus(ctx, in, out)
}

func (r *RawFS) FsyncDir(ctx context.Context, in *fuse.FsyncIn) fuse.Status {
	if !r.ok(&in.InHeader) {
		return fuse.EACCES
	}
	return r.RawFileSystem.FsyncDir(ctx, in)
}
