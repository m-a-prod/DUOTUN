//! Keep the routed Winsock socket in Tokio. Windows SOCKETs are not Unix
//! descriptors and ownership cannot be transferred via os.NewFile.
use std::ffi::c_void;
use std::io;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;

use super::{DuoNetIo, TcpStream, Ticket};

const BUFFER_SIZE: usize = 32 * 1024;

struct Operation {
    buffer: Vec<u8>,
    done: oneshot::Sender<(Vec<u8>, i32)>,
}

unsafe extern "C" fn complete(op: *mut c_void, count: i32) {
    // SAFETY: DuoNetIo calls this exactly once and has stopped using the
    // buffer. If the relay was cancelled, send drops the returned buffer.
    let op = unsafe { Box::from_raw(op.cast::<Operation>()) };
    let _ = op.done.send((op.buffer, count));
}

impl Ticket {
    async fn transfer(
        &self,
        mut buffer: Vec<u8>,
        write: Option<usize>,
    ) -> io::Result<(Vec<u8>, usize)> {
        let (done, result) = oneshot::channel();
        let data = buffer.as_mut_ptr();
        let len = write.unwrap_or(buffer.len());
        assert!(len <= buffer.len());
        let op = Box::into_raw(Box::new(Operation { buffer, done }));
        // SAFETY: the ticket is live until Go has looked it up. The heap
        // buffer belongs to op until complete, independent of this future.
        unsafe {
            DuoNetIo(
                self.0,
                write.is_some().into(),
                data,
                len as i32,
                op.cast(),
                complete,
            )
        };
        let (buffer, count) = result.await.map_err(io::Error::other)?;
        if count < 0 || count as usize > len || (write.is_some() && count as usize != len) {
            return Err(io::Error::other("gVisor TCP transfer failed"));
        }
        Ok((buffer, count as usize))
    }

    pub async fn attach(self, mut upstream: TcpStream) -> io::Result<()> {
        let (mut reader, mut writer) = upstream.split();
        let upload = async {
            let mut buf = vec![0; BUFFER_SIZE];
            loop {
                let n;
                (buf, n) = self.transfer(buf, None).await?;
                if n == 0 {
                    return writer.shutdown().await;
                }
                writer.write_all(&buf[..n]).await?;
            }
        };
        let download = async {
            let mut buf = vec![0; BUFFER_SIZE];
            loop {
                let n = reader.read(&mut buf).await?;
                // A zero-length write half-closes the virtual connection.
                (buf, _) = self.transfer(buf, Some(n)).await?;
                if n == 0 {
                    return Ok(());
                }
            }
        };
        tokio::try_join!(upload, download)?;
        Ok(())
    }
}
