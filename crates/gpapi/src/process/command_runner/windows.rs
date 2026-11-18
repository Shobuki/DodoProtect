use std::{
  io::{self, Read, Write},
  process::{Child, Command, Output, Stdio},
  sync::mpsc::{self, RecvTimeoutError},
  thread,
  time::{Duration, Instant},
};

use crate::collection::CollectionControl;

#[derive(Clone, Copy)]
pub(crate) enum ChildInput<'a> {
  Null,
  Frame(&'a [u8]),
  Terminal,
}

pub(crate) struct ObservedOutput {
  pub output: Output,
  pub input_error: Option<io::Error>,
}

enum OutputEvent {
  Stdout(Vec<u8>),
  Stderr(Vec<u8>),
  InputError(io::Error),
  ReaderError(io::Error),
  InputFinished,
}

/// Run a bounded collector process while checking cancellation between reads.
pub(crate) fn run_controlled(
  command: Command,
  control: &dyn CollectionControl,
  output_limit: usize,
) -> io::Result<Output> {
  run(command, control, Some(output_limit), None, ChildInput::Null).map(|observed| observed.output)
}

pub(crate) fn run_observed(
  command: Command,
  control: &dyn CollectionControl,
  output_limit: Option<usize>,
  observer: &mut dyn FnMut(&[u8]),
  stderr_sink: &mut dyn Write,
  stdin: ChildInput<'_>,
) -> io::Result<ObservedOutput> {
  run(command, control, output_limit, Some((observer, stderr_sink)), stdin)
}

fn run(
  mut command: Command,
  control: &dyn CollectionControl,
  output_limit: Option<usize>,
  mut observation: Option<(&mut dyn FnMut(&[u8]), &mut dyn Write)>,
  stdin: ChildInput<'_>,
) -> io::Result<ObservedOutput> {
  control.check()?;
  command.stdout(if output_limit.is_some() {
    Stdio::piped()
  } else {
    Stdio::inherit()
  });
  command.stdin(match stdin {
    ChildInput::Null => Stdio::null(),
    ChildInput::Frame(_) => Stdio::piped(),
    ChildInput::Terminal => Stdio::inherit(),
  });
  if observation.is_some() {
    command.stderr(Stdio::piped());
  }

  let mut child = ChildGuard(command.spawn()?);
  let (sender, receiver) = mpsc::channel();
  let mut has_reader = false;
  if let Some(stdout) = child.0.stdout.take() {
    has_reader = true;
    spawn_reader(stdout, sender.clone(), false);
  }
  if let Some(stderr) = child.0.stderr.take() {
    has_reader = true;
    spawn_reader(stderr, sender.clone(), true);
  }

  let mut input_pending = false;
  if let ChildInput::Frame(frame) = stdin {
    if let Some(mut pipe) = child.0.stdin.take() {
      input_pending = true;
      let sender = sender.clone();
      let frame = frame.to_vec();
      thread::spawn(move || {
        if let Err(error) = pipe.write_all(&frame) {
          let _ = sender.send(OutputEvent::InputError(error));
        }
        let _ = sender.send(OutputEvent::InputFinished);
      });
    }
  }
  drop(sender);

  let mut stdout = Vec::new();
  let mut stderr = Vec::new();
  let mut input_error = None;
  let mut status = None;
  let mut exited_at = None;
  let mut readers_finished = !has_reader;
  loop {
    if let Err(error) = control.check() {
      child.stop();
      return Err(error);
    }

    if status.is_none() {
      status = child.0.try_wait()?;
      if status.is_some() {
        exited_at = Some(Instant::now());
      }
    }

    match receiver.recv_timeout(Duration::from_millis(10)) {
      Ok(OutputEvent::Stdout(bytes)) => {
        if output_limit.is_some_and(|limit| bytes.len() > limit.saturating_sub(stdout.len())) {
          child.stop();
          return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Command output exceeds its limit",
          ));
        }
        stdout.extend_from_slice(&bytes);
      }
      Ok(OutputEvent::Stderr(bytes)) => {
        if let Some((observer, sink)) = observation.as_mut() {
          observer(&bytes);
          sink.write_all(&bytes)?;
        } else {
          stderr.extend_from_slice(&bytes);
        }
      }
      Ok(OutputEvent::InputError(error)) => input_error = Some(error),
      Ok(OutputEvent::ReaderError(error)) => {
        child.stop();
        return Err(error);
      }
      Ok(OutputEvent::InputFinished) => input_pending = false,
      Err(RecvTimeoutError::Disconnected) => readers_finished = true,
      Err(RecvTimeoutError::Timeout) => {}
    }

    if status.is_some()
      && (readers_finished || exited_at.is_some_and(|time| time.elapsed() >= Duration::from_millis(250)))
    {
      if matches!(stdin, ChildInput::Frame(_)) && input_pending && input_error.is_none() {
        input_error = Some(io::Error::new(
          io::ErrorKind::BrokenPipe,
          "Child exited before receiving its credential",
        ));
      }
      return Ok(ObservedOutput {
        output: Output {
          status: status.expect("status was checked above"),
          stdout,
          stderr,
        },
        input_error,
      });
    }
  }
}

fn spawn_reader<R: Read + Send + 'static>(mut reader: R, sender: mpsc::Sender<OutputEvent>, is_stderr: bool) {
  thread::spawn(move || {
    let mut buffer = [0u8; 8192];
    loop {
      match reader.read(&mut buffer) {
        Ok(0) => break,
        Ok(length) => {
          let bytes = buffer[..length].to_vec();
          let event = if is_stderr {
            OutputEvent::Stderr(bytes)
          } else {
            OutputEvent::Stdout(bytes)
          };
          if sender.send(event).is_err() {
            return;
          }
        }
        Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
        Err(error) => {
          let _ = sender.send(OutputEvent::ReaderError(error));
          break;
        }
      }
    }
  });
}

struct ChildGuard(Child);

impl ChildGuard {
  fn stop(&mut self) {
    let _ = self.0.kill();
    let _ = self.0.wait();
  }
}

impl Drop for ChildGuard {
  fn drop(&mut self) {
    self.stop();
  }
}
