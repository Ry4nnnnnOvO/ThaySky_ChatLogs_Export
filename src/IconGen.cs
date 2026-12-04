using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.IO;
using System.Runtime.InteropServices;

class IconGen {
    static Bitmap Draw(int size) {
        var bmp = new Bitmap(size, size, PixelFormat.Format32bppArgb);
        using (var g = Graphics.FromImage(bmp)) {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.Clear(Color.Transparent);

            float pad = size * 0.03f;
            float r = size * 0.22f;
            var rect = new RectangleF(pad, pad, size - 2*pad, size - 2*pad);
            var path = new GraphicsPath();
            float d = r * 2;
            path.AddArc(rect.X, rect.Y, d, d, 180, 90);
            path.AddArc(rect.Right - d, rect.Y, d, d, 270, 90);
            path.AddArc(rect.Right - d, rect.Bottom - d, d, d, 0, 90);
            path.AddArc(rect.X, rect.Bottom - d, d, d, 90, 90);
            path.CloseFigure();

            var c1 = Color.FromArgb(124, 92, 255);
            var c2 = Color.FromArgb(86, 190, 255);
            using (var brush = new LinearGradientBrush(rect, c1, c2, 45f))
                g.FillPath(brush, path);

            float bw = size * 0.54f, bh = size * 0.36f;
            float bx = (size - bw) / 2, by = size * 0.28f;
            float br = size * 0.09f;
            var bp = new GraphicsPath();
            float bd = br * 2;
            bp.AddArc(bx, by, bd, bd, 180, 90);
            bp.AddArc(bx + bw - bd, by, bd, bd, 270, 90);
            bp.AddArc(bx + bw - bd, by + bh - bd, bd, bd, 0, 90);
            bp.AddArc(bx, by + bh - bd, bd, bd, 90, 90);
            bp.CloseFigure();
            using (var wb = new SolidBrush(Color.White)) g.FillPath(wb, bp);

            var pts = new PointF[] {
                new PointF(bx + bw*0.26f, by + bh - 1),
                new PointF(bx + bw*0.18f, by + bh + size*0.11f),
                new PointF(bx + bw*0.44f, by + bh - 1)
            };
            using (var wb2 = new SolidBrush(Color.White)) g.FillPolygon(wb2, pts);

            float dot = Math.Max(2f, size * 0.045f);
            float dy = by + bh/2 - dot/2;
            using (var db = new SolidBrush(Color.White)) {
                for (int i = 0; i < 3; i++)
                    g.FillEllipse(db, bx + bw*0.26f + i * bw * 0.17f, dy, dot, dot);
            }
        }
        return bmp;
    }

    static byte[] ToBmp(Bitmap bmp) {
        int w = bmp.Width, h = bmp.Height;
        var ms = new MemoryStream();
        var bw = new BinaryWriter(ms);
        bw.Write(40);
        bw.Write(w);
        bw.Write(h * 2);
        bw.Write((short)1);
        bw.Write((short)32);
        bw.Write(0);
        bw.Write(w * h * 4);
        bw.Write(0); bw.Write(0); bw.Write(0); bw.Write(0);
        var data = bmp.LockBits(new Rectangle(0, 0, w, h), ImageLockMode.ReadOnly, PixelFormat.Format32bppArgb);
        byte[] buf = new byte[w * h * 4];
        for (int y = 0; y < h; y++) {
            IntPtr src = IntPtr.Add(data.Scan0, (h - 1 - y) * data.Stride);
            Marshal.Copy(src, buf, y * w * 4, w * 4);
        }
        bmp.UnlockBits(data);
        bw.Write(buf);
        int maskStride = ((w + 31) / 32) * 4;
        bw.Write(new byte[maskStride * h]);
        bw.Flush();
        return ms.ToArray();
    }

    static void Main(string[] args) {
        int[] sizes = { 16, 24, 32, 48, 64, 128, 256 };
        var blobs = new byte[sizes.Length][];
        for (int i = 0; i < sizes.Length; i++) {
            using (var bmp = Draw(sizes[i])) blobs[i] = ToBmp(bmp);
        }
        using (var fs = new FileStream(args[0], FileMode.Create))
        using (var bw = new BinaryWriter(fs)) {
            bw.Write((ushort)0); bw.Write((ushort)1); bw.Write((ushort)sizes.Length);
            int off = 6 + 16 * sizes.Length;
            for (int i = 0; i < sizes.Length; i++) {
                int s = sizes[i];
                bw.Write((byte)(s >= 256 ? 0 : s));
                bw.Write((byte)(s >= 256 ? 0 : s));
                bw.Write((byte)0); bw.Write((byte)0);
                bw.Write((ushort)1); bw.Write((ushort)32);
                bw.Write((uint)blobs[i].Length);
                bw.Write((uint)off);
                off += blobs[i].Length;
            }
            foreach (var b in blobs) bw.Write(b);
        }
        Console.WriteLine("OK");
    }
}
