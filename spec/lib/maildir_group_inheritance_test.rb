require 'minitest/autorun'
require 'tmpdir'
require 'fileutils'
require 'ostruct'
require_relative '../../lib/postal/sender'
require_relative '../../lib/postal/maildir_sender'

module Postal
  class SendResult
    attr_accessor :log_id, :details, :type, :time
  end unless const_defined?(:SendResult)
end

class MaildirGroupInheritanceTest < Minitest::Test
  def setup
    skip 'setgid inheritance requires a Unix filesystem' if File::ALT_SEPARATOR
    @root = Dir.mktmpdir('postal-maildir-test-')
    File.chmod(0o2770, @root)
    @sender = Postal::MaildirSender.allocate
    @sender.instance_variable_set(:@maildir_path, @root)
    @sender.instance_variable_set(:@log_id, 'TEST')
  end

  def teardown
    FileUtils.remove_entry(@root) if @root && File.exist?(@root)
  end

  def deliver
    server = OpenStruct.new(http_endpoints: [])
    message = OpenStruct.new(route: OpenStruct.new(server: server), recipient_domain: 'example.test',
                             recipient_username: 'mailbox', raw_message: "Subject: test\n\nbody")
    assert_equal 'Sent', @sender.send_message(message).type
  end

  def assert_inherited_directories
    domain = File.join(@root, 'example.test')
    mailbox = File.join(domain, 'mailbox')
    [domain, mailbox, *%w[new cur tmp].map { |name| File.join(mailbox, name) }].each do |path|
      assert File.directory?(path), "missing #{path}"
      assert_equal 0o2000, File.stat(path).mode & 0o2000, "setgid missing on #{path}"
      assert_equal File.stat(@root).gid, File.stat(path).gid, "wrong group on #{path}"
    end
  end

  def test_new_maildir_inherits_group_at_every_level
    deliver
    assert_inherited_directories
  end

  def test_existing_writable_domain_is_setgid_before_mailbox_creation
    domain = File.join(@root, 'example.test')
    Dir.mkdir(domain)
    File.chmod(0o770, domain)
    deliver
    assert_inherited_directories
  end
end
