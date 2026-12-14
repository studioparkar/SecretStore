import CryptoKit
import Darwin
import Foundation
import LightweightCodeRequirements
import Security

public indirect enum CLIInstallError: Error, Sendable, Equatable, CustomStringConvertible {
 case bundledCLIMissing(URL)
 case managedDirectoryCreationFailed(URL, Int32)
 case managedDirectoryPermissionFailed(URL, Int32)
 case bundledCLIReadFailed(URL, Int32)
 case managedCLIReadFailed(URL, Int32)
 case unsafeDestination(URL)
 case repairRequired(URL)
 case stagingWriteFailed(URL, Int32)
 case stagingPermissionFailed(URL, Int32)
 case invalidCodeSignature(URL, Int32)
 case quarantineRemovalFailed(URL, Int32)
 case atomicReplacementFailed(stagingURL: URL, managedURL: URL, posixCode: Int32)
 case selfTestLaunchFailed(URL, Int32)
 case selfTestNonzeroExit(URL, Int32)
 case selfTestTerminated(URL, Int32)
 case selfTestInvalidResponse(URL)
 case selfTestRollbackFailed(
  originalError: CLIInstallError, stagingURL: URL, managedURL: URL, posixCode: Int32)

 public var repairRecommended: Bool {
  switch self {
  case .repairRequired:
   true
  case .selfTestLaunchFailed(_, let posixCode):
   posixCode == Int32(EPERM)
  case .selfTestRollbackFailed(let originalError, _, _, _):
   originalError.repairRecommended
  default:
   false
  }
 }

 public var description: String {
  switch self {
  case .bundledCLIMissing(let url):
   "Bundled CLI was not found at \(url.path)."
  case .managedDirectoryCreationFailed(let url, _):
   "Could not create the managed CLI directory at \(url.path)."
  case .managedDirectoryPermissionFailed(let url, _):
   "Could not secure the managed CLI directory at \(url.path)."
  case .bundledCLIReadFailed(let url, _):
   "Could not read the bundled CLI at \(url.path)."
  case .managedCLIReadFailed(let url, _):
   "Could not read the managed CLI at \(url.path)."
  case .unsafeDestination(let url):
   "SecretStore can’t verify ownership of \(url.path). Move the existing item aside before installing."
  case .repairRequired(let url):
   "The signed CLI at \(url.path) needs repair. Choose Repair CLI to reinstall it."
  case .stagingWriteFailed(let url, _):
   "Could not stage the managed CLI at \(url.path)."
  case .stagingPermissionFailed(let url, _):
   "Could not make the staged CLI executable at \(url.path)."
  case .invalidCodeSignature(let url, _):
   "SecretStore couldn’t verify the signed CLI at \(url.path)."
  case .quarantineRemovalFailed(let url, _):
   "Could not remove quarantine from the staged CLI at \(url.path)."
  case .atomicReplacementFailed(_, let managedURL, _):
   "Could not replace the managed CLI at \(managedURL.path)."
  case .selfTestLaunchFailed(let url, _):
   "Staged CLI could not be launched at \(url.path)."
  case .selfTestNonzeroExit(let url, let status):
   "Staged CLI self-test exited with status \(status) at \(url.path)."
  case .selfTestTerminated(let url, let signal):
   "Staged CLI self-test was terminated by signal \(signal) at \(url.path)."
  case .selfTestInvalidResponse(let url):
   "Staged CLI returned an invalid version or build at \(url.path)."
  case .selfTestRollbackFailed(_, _, let managedURL, _):
   "CLI verification failed and the prior installation could not be restored at \(managedURL.path)."
  }
 }
}

public struct CLIInstallResult: Sendable, Equatable {
 public var managedURL: URL
 public var installedOrUpdated: Bool
 public var message: String

 public init(managedURL: URL, installedOrUpdated: Bool, message: String) {
  self.managedURL = managedURL
  self.installedOrUpdated = installedOrUpdated
  self.message = message
 }
}

public struct CLIInstaller {
 private static let quarantineAttribute = "com.apple.quarantine"

 private let managedURL: URL
 #if DEBUG
  private var fixtureSignature: ((URL) -> CLISignatureMetadata?)?
  private var versionOutput: ((URL) throws -> Data)?

  @_spi(Checks) public init(
   managedURL: URL, fixtureSignature: @escaping (URL) -> CLISignatureMetadata?,
   versionOutput: @escaping (URL) throws -> Data
  ) {
   self.managedURL = managedURL
   self.fixtureSignature = fixtureSignature
   self.versionOutput = versionOutput
  }
 #endif

 public init(managedURL: URL? = nil) throws {
  self.managedURL = try managedURL ?? AgentSecretsPaths.managedCLIURL()
 }

 private func signature(at url: URL, embedded: Bool = false) -> CLISignatureMetadata? {
  #if DEBUG
   if let fixtureSignature { return fixtureSignature(url) }
  #endif
  if embedded { return CLISignatureMetadataResolver.embeddedMetadata(at: url) }
  return CLISignatureMetadataResolver.signedExecutableMetadata(at: url.path)
 }

 public func installBundledCLI(from bundledURL: URL, repair: Bool = false) throws
  -> CLIInstallResult
 {
  let source = open(
   Self.physicalPath(bundledURL), O_RDONLY | O_CLOEXEC | O_NOFOLLOW_ANY | O_NONBLOCK)
  guard source >= 0 else {
   if errno == ENOENT { throw CLIInstallError.bundledCLIMissing(bundledURL) }
   throw CLIInstallError.bundledCLIReadFailed(bundledURL, errno)
  }
  defer { close(source) }
  var sourceInfo = stat()
  guard fstat(source, &sourceInfo) == 0, sourceInfo.st_mode & S_IFMT == S_IFREG,
   let expected = signature(at: bundledURL, embedded: true), expected.isOfficial,
   FileID(sourceInfo).matchesPath(bundledURL)
  else { throw CLIInstallError.invalidCodeSignature(bundledURL, errSecCSReqFailed) }
  let sourceHash: SHA256.Digest
  do {
   sourceHash = try Self.digest(source)
  } catch {
   throw CLIInstallError.bundledCLIReadFailed(bundledURL, Self.posixCode(from: error))
  }

  let directory = managedURL.deletingLastPathComponent()
  let dir = try Self.openDirectory(directory)
  defer { close(dir) }
  var directoryInfo = stat()
  guard fstat(dir, &directoryInfo) == 0, directoryInfo.st_uid == geteuid() else {
   throw CLIInstallError.unsafeDestination(directory)
  }
  let previous = try Self.snapshot(managedURL, in: dir)
  let changed = previous?.hash != sourceHash
  if let previous {
   if !changed {
    if previous.healthy {
     return result("agent-secrets is already up to date", changed: false)
    }
    guard repair else { throw CLIInstallError.repairRequired(managedURL) }
   } else {
    guard let installed = signature(at: managedURL), installed.isOfficial,
     installed.designatedRequirement == expected.designatedRequirement,
     previous.id.matchesPath(managedURL)
    else { throw CLIInstallError.unsafeDestination(managedURL) }
   }
  }
  if directoryInfo.st_mode & 0o7777 != 0o700, fchmod(dir, 0o700) != 0 {
   throw CLIInstallError.managedDirectoryPermissionFailed(directory, errno)
  }

  let staging = directory.appendingPathComponent(
   ".\(managedURL.lastPathComponent).\(UUID().uuidString).staging")
  let stagedID = try Self.stage(source, at: staging, in: dir)
  var cleanupID: FileID? = stagedID
  defer {
   if let cleanupID, cleanupID.matches(staging, in: dir) {
    _ = unlinkat(dir, staging.lastPathComponent, 0)
   }
  }
  guard let staged = try Self.snapshot(staging, in: dir),
   staged.id == stagedID, staged.hash == sourceHash, staged.healthy,
   signature(at: staging) == expected
  else { throw CLIInstallError.invalidCodeSignature(staging, errSecCSReqFailed) }
  try checkVersion(at: staging, expected: expected)

  // Don't publish a changed staging file or clobber an item created during the test.
  guard try Self.snapshot(staging, in: dir) == staged else {
   throw CLIInstallError.invalidCodeSignature(staging, errSecCSReqFailed)
  }
  guard try Self.snapshot(managedURL, in: dir) == previous else {
   throw CLIInstallError.unsafeDestination(managedURL)
  }
  let flags = UInt32(previous == nil ? RENAME_EXCL : RENAME_SWAP)
  guard renameatx_np(dir, staging.lastPathComponent, dir, managedURL.lastPathComponent, flags) == 0
  else {
   throw CLIInstallError.atomicReplacementFailed(
    stagingURL: staging, managedURL: managedURL, posixCode: errno)
  }
  cleanupID = nil
  do {
   // Also check what was displaced by the atomic exchange before deleting it.
   if let previous, try Self.snapshot(staging, in: dir) != previous {
    throw CLIInstallError.unsafeDestination(managedURL)
   }
   guard try Self.snapshot(managedURL, in: dir) == staged, signature(at: managedURL) == expected
   else {
    throw CLIInstallError.invalidCodeSignature(managedURL, errSecCSReqFailed)
   }
  } catch {
   let failure = (error as? CLIInstallError) ?? .invalidCodeSignature(managedURL, errSecCSReqFailed)
   let restored: Bool
   if !stagedID.matches(managedURL, in: dir) {
    restored = false
   } else if previous != nil {
    restored =
     renameatx_np(dir, staging.lastPathComponent, dir, managedURL.lastPathComponent, flags) == 0
    if restored { cleanupID = stagedID }
   } else {
    restored = unlinkat(dir, managedURL.lastPathComponent, 0) == 0
   }
   guard restored else {
    throw CLIInstallError.selfTestRollbackFailed(
     originalError: failure, stagingURL: staging, managedURL: managedURL, posixCode: errno)
   }
   throw failure
  }
  var installed = result(
   changed ? "Installed agent-secrets" : "Repaired agent-secrets", changed: changed)
  if let previous,
   !previous.id.matches(staging, in: dir) || unlinkat(dir, staging.lastPathComponent, 0) != 0
  {
   installed.message += " The previous CLI could not be removed at \(staging.path)."
  }
  return installed
 }

 private func result(_ action: String, changed: Bool) -> CLIInstallResult {
  CLIInstallResult(
   managedURL: managedURL, installedOrUpdated: changed,
   message:
    "\(action) at \(managedURL.path). Run it by full path, or add \(managedURL.deletingLastPathComponent().path) to PATH."
  )
 }

 // Handle the system's temporary-directory aliases without resolving any user-controlled symlink.
 private static func physicalPath(_ url: URL) -> String {
  let path = url.path
  return path.hasPrefix("/var/") || path.hasPrefix("/tmp/") ? "/private" + path : path
 }

 private static func openDirectory(_ url: URL) throws -> Int32 {
  let flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW_ANY
  let fd = open(physicalPath(url), flags)
  if fd >= 0 { return fd }
  guard errno == ENOENT, url.path != "/" else { throw CLIInstallError.unsafeDestination(url) }
  let parent = try openDirectory(url.deletingLastPathComponent())
  defer { close(parent) }
  guard mkdirat(parent, url.lastPathComponent, 0o700) == 0 || errno == EEXIST else {
   throw CLIInstallError.managedDirectoryCreationFailed(url, errno)
  }
  let created = openat(parent, url.lastPathComponent, flags)
  guard created >= 0 else { throw CLIInstallError.unsafeDestination(url) }
  return created
 }

 private struct FileID: Equatable {
  let device: dev_t
  let inode: ino_t

  init(_ info: stat) {
   device = info.st_dev
   inode = info.st_ino
  }

  func matches(_ url: URL, in directory: Int32) -> Bool {
   var info = stat()
   return fstatat(directory, url.lastPathComponent, &info, AT_SYMLINK_NOFOLLOW) == 0
    && self == FileID(info)
  }

  // Security.framework takes a path. Bind it back to the directory-relative object
  // before accepting a signature or acting on the result of a verification.
  func matchesPath(_ url: URL) -> Bool {
   let fd = open(CLIInstaller.physicalPath(url), O_RDONLY | O_NOFOLLOW_ANY | O_CLOEXEC | O_NONBLOCK)
   guard fd >= 0 else { return false }
   defer { close(fd) }
   var info = stat()
   return fstat(fd, &info) == 0 && self == FileID(info)
  }
 }

 private struct Snapshot: Equatable {
  let id: FileID
  let hash: SHA256.Digest
  let healthy: Bool
 }

 private static func snapshot(_ url: URL, in directory: Int32) throws -> Snapshot? {
  let fd = openat(directory, url.lastPathComponent, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
  guard fd >= 0 else {
   if errno == ENOENT { return nil }
   throw CLIInstallError.unsafeDestination(url)
  }
  defer { close(fd) }
  var info = stat()
  guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG,
   info.st_uid == geteuid(), info.st_nlink == 1, FileID(info).matchesPath(url)
  else { throw CLIInstallError.unsafeDestination(url) }
  let unquarantined = fgetxattr(fd, quarantineAttribute, nil, 0, 0, 0) == -1 && errno == ENOATTR
  do {
   return Snapshot(
    id: FileID(info), hash: try digest(fd), healthy: unquarantined && info.st_mode & 0o7777 == 0o755
   )
  } catch {
   throw CLIInstallError.managedCLIReadFailed(url, posixCode(from: error))
  }
 }

 private static func digest(_ fd: Int32) throws -> SHA256.Digest {
  let file = FileHandle(fileDescriptor: fd, closeOnDealloc: false)
  var sha = SHA256()
  while let data = try file.read(upToCount: 256 * 1024), !data.isEmpty {
   sha.update(data: data)
  }
  return sha.finalize()
 }

 private static func stage(_ source: Int32, at url: URL, in directory: Int32) throws -> FileID {
  let fd = openat(
   directory, url.lastPathComponent, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0o600)
  guard fd >= 0 else { throw CLIInstallError.stagingWriteFailed(url, errno) }
  defer { close(fd) }
  var info = stat()
  guard fstat(fd, &info) == 0 else { throw CLIInstallError.stagingWriteFailed(url, errno) }
  let id = FileID(info)
  do {
   guard lseek(source, 0, SEEK_SET) == 0,
    fcopyfile(source, fd, nil, copyfile_flags_t(COPYFILE_DATA)) == 0
   else {
    throw CLIInstallError.stagingWriteFailed(url, errno)
   }
   guard fchmod(fd, 0o755) == 0 else { throw CLIInstallError.stagingPermissionFailed(url, errno) }
   guard fremovexattr(fd, quarantineAttribute, 0) == 0 || errno == ENOATTR else {
    throw CLIInstallError.quarantineRemovalFailed(url, errno)
   }
   return id
  } catch {
   if id.matches(url, in: directory) { _ = unlinkat(directory, url.lastPathComponent, 0) }
   throw error
  }
 }

 private static func runVersionSelfTest(at url: URL, expected: CLISignatureMetadata) throws -> Data
 {
  let process = Process()
  process.executableURL = url
  process.arguments = ["version", "--json"]
  process.environment = [:]
  process.standardInput = FileHandle.nullDevice
  // Enforce the verified identity in the kernel at exec, not just at preflight.
  process.launchRequirement = try LaunchCodeRequirement.allOf {
   SigningIdentifier(expected.bundleIdentifier)
   TeamIdentifier(expected.teamIdentifier)
   CodeDirectoryHash.in(Array(expected.cdHashes))
   ProcessCodeSigningFlags.isSuperset(of: .isHardenedRuntimeEnforced)
  }
  let standardOutput = Pipe()
  process.standardOutput = standardOutput
  process.standardError = FileHandle.nullDevice

  do {
   try process.run()
  } catch {
   throw Self.selfTestLaunchFailure(at: url, causedBy: error)
  }

  let output = standardOutput.fileHandleForReading.readDataToEndOfFile()
  process.waitUntilExit()
  guard process.terminationReason == .exit else {
   throw CLIInstallError.selfTestTerminated(url, process.terminationStatus)
  }
  guard process.terminationStatus == 0 else {
   throw CLIInstallError.selfTestNonzeroExit(url, process.terminationStatus)
  }
  return output
 }

 private func checkVersion(at url: URL, expected: CLISignatureMetadata) throws {
  let output: Data
  #if DEBUG
   if let versionOutput {
    output = try versionOutput(url)
   } else {
    output = try Self.runVersionSelfTest(at: url, expected: expected)
   }
  #else
   output = try Self.runVersionSelfTest(at: url, expected: expected)
  #endif

  struct VersionResponse: Decodable {
   let ok: Bool
   let protocolVersion: Int
   let cliVersion: String
   let buildID: String

   enum CodingKeys: String, CodingKey {
    case ok
    case protocolVersion = "protocol_version"
    case cliVersion = "cli_version"
    case buildID = "build_id"
   }
  }

  guard let response = try? JSONDecoder().decode(VersionResponse.self, from: output),
   response.ok,
   response.protocolVersion == AgentSecretsConstants.protocolVersion,
   response.cliVersion == AgentSecretsConstants.cliVersion,
   response.buildID == expected.buildID
  else {
   throw CLIInstallError.selfTestInvalidResponse(url)
  }
 }

 @_spi(Checks) public static func selfTestLaunchFailure(
  at url: URL, causedBy error: Error
 ) -> CLIInstallError {
  .selfTestLaunchFailed(url, posixCode(from: error))
 }

 private static func posixCode(from error: Error) -> Int32 {
  let error = error as NSError
  if error.domain == NSPOSIXErrorDomain {
   return Int32(error.code)
  }
  if let underlying = error.userInfo[NSUnderlyingErrorKey] as? NSError,
   underlying.domain == NSPOSIXErrorDomain
  {
   return Int32(underlying.code)
  }
  return Int32(EIO)
 }
}
