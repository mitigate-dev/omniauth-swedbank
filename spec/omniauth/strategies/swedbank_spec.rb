require 'spec_helper'
require 'rack-protection'
require 'rack/session'

describe OmniAuth::Strategies::Swedbank do

  PRIVATE_KEY = File.read(File.join(RSpec.configuration.cert_folder, 'request.private.pem'))
  PUBLIC_KEY = File.read(File.join(RSpec.configuration.cert_folder, 'response.public.pem'))
  PUBLIC_KEY_V009 = File.read(File.join(RSpec.configuration.cert_folder, 'response.v009.public.pem'))

  let(:token){ Rack::Protection::AuthenticityToken.random_token }

  let(:last_response_nonce) { last_response.body.match(/name="VK_NONCE" value="([^"]*)"/)[1] }
  let(:last_response_mac) { last_response.body.match(/name="VK_MAC" value="([^"]*)"/)[1] }

  let(:auth_hash){ last_request.env['omniauth.auth'] }

  def failure_location(message)
    "/auth/failure?message=#{message}&strategy=swedbank"
  end

  # Starts a login and returns the VK_NONCE sent to the bank
  def start_login
    post('/auth/swedbank', {}, 'rack.session' => {csrf: token}, 'HTTP_X_CSRF_TOKEN' => token)
    last_response.body.match(/name="VK_NONCE" value="([^"]*)"/)[1]
  end

  # Session of a login that was started with the given nonce
  def login_session(nonce)
    { 'rack.session' => { 'omniauth.swedbank.nonce' => nonce } }
  end

  # Signs a response in the name of the bank. Works with strategies that are
  # configured with PUBLIC_KEY_V009, which is the certificate of PRIVATE_KEY.
  def response_mac(digest, values)
    sig_str = values.map{|v| '%03d' % v.to_s.length + v.to_s.dup.force_encoding('ascii')}.join
    Base64.encode64(OpenSSL::PKey::RSA.new(PRIVATE_KEY).sign(digest, sig_str))
  end

  context 'v008 (default)' do
    let(:app){ Rack::Builder.new do |b|
      b.use Rack::Session::Cookie, {secret: '5242e6bd9daf0e9645c2d4e22b11ba8cee0bed44439906d5f1bd5dad409d8637'}
      b.use(OmniAuth::Strategies::Swedbank, PRIVATE_KEY, PUBLIC_KEY, 'MY_SND_ID', 'MY_REC_ID')
      b.run lambda{|env| [404, {}, ['Not Found']]}
    end.to_app }

    context 'request phase' do
      EXPECTED_VALUES_V008 = {
        'VK_SERVICE' => '4002',
        'VK_VERSION' => '008',
        'VK_SND_ID' =>  'MY_SND_ID',
        'VK_REC_ID' =>  'MY_REC_ID',
        'VK_RETURN' =>  'http://example.org/auth/swedbank/callback'
      }

      before(:each) do
        post(
          '/auth/swedbank',
          {},
          'rack.session' => {csrf: token},
          'HTTP_X_CSRF_TOKEN' => token
        )
      end

      it 'displays a single form' do
        expect(last_response.status).to eq(200)
        expect(last_response.body.scan('<form').size).to eq(1)
      end

      it 'has JavaScript code to submit the form after it is created' do
        expect(last_response.body).to be_include('</form><script type="text/javascript">document.forms[0].submit();</script>')
      end

      EXPECTED_VALUES_V008.each_pair do |k,v|
        it "has hidden input field #{k} => #{v}" do
          expect(last_response.body.scan(
            "<input type=\"hidden\" name=\"#{k}\" value=\"#{v}\"").size).to eq(1)
        end
      end

      it 'has a 20 byte long nonce field value' do
        expect(last_response_nonce.bytesize).to eq(20)
      end

      it 'stores the nonce in the session' do
        expect(last_request.env['rack.session']['omniauth.swedbank.nonce']).to eq(last_response_nonce)
      end

      it 'has a correct VK_MAC signature' do
        sig_str =
          '0044002' + # VK_SERVICE
          '003008' +  # VK_VERSION
          '009MY_SND_ID' +  # VK_SND_ID
          '009MY_REC_ID' +  # VK_REC_ID
          "020#{last_response_nonce}" +  # VK_NONCE
          "041#{EXPECTED_VALUES_V008['VK_RETURN']}"  # V_RETURN

        private_key = OpenSSL::PKey::RSA.new(PRIVATE_KEY)
        expected_mac = Base64.encode64(private_key.sign(OpenSSL::Digest::SHA1.new, sig_str))
        expect(last_response_mac).to eq(expected_mac)
      end

      it 'does not include VK_DATETIME field' do
        expect(last_response.body).not_to include('name="VK_DATETIME"')
      end

      it 'does not include VK_RID field' do
        expect(last_response.body).not_to include('name="VK_RID"')
      end

      it 'outputs a deprecation warning' do
        expect { post('/auth/swedbank', {}, 'rack.session' => {csrf: token}, 'HTTP_X_CSRF_TOKEN' => token) }
          .to output(/DEPRECATION.*v008.*2026-06-02/).to_stderr
      end

      context 'with default options' do
        it 'has the default action tag value' do
          expect(last_response.body).to be_include("action='https://www.swedbank.lv/banklink'")
        end

        it 'has the default VK_LANG value' do
          expect(last_response.body).to be_include("action='https://www.swedbank.lv/banklink'")
        end
      end

      context 'with custom options' do
        let(:app){ Rack::Builder.new do |b|
          b.use Rack::Session::Cookie, {secret: '5242e6bd9daf0e9645c2d4e22b11ba8cee0bed44439906d5f1bd5dad409d8637'}
          b.use(OmniAuth::Strategies::Swedbank, PRIVATE_KEY, PUBLIC_KEY, 'MY_SND_ID', 'MY_REC_ID',
            site: 'https://test.lv/banklink')
          b.run lambda{|env| [404, {}, ['Not Found']]}
        end.to_app }

        it 'has the custom action tag value' do
          expect(last_response.body).to be_include("action='https://test.lv/banklink'")
        end
      end

      context 'with non-existant private key files' do
        let(:app){ Rack::Builder.new do |b|
          b.use Rack::Session::Cookie, {secret: '5242e6bd9daf0e9645c2d4e22b11ba8cee0bed44439906d5f1bd5dad409d8637'}
          b.use(OmniAuth::Strategies::Swedbank, 'missing-private-key-file.pem', PUBLIC_KEY, 'MY_SND_ID', 'MY_REC_ID')
          b.run lambda{|env| [404, {}, ['Not Found']]}
        end.to_app }

        it 'redirects to /auth/failure with appropriate query params' do
          expect(last_response.status).to eq(302)
          expect(last_response.headers['Location']).to eq('/auth/failure?message=private_key_load_err&strategy=swedbank')
        end
      end

      context 'with invalid version' do
        let(:app){ Rack::Builder.new do |b|
          b.use Rack::Session::Cookie, {secret: '5242e6bd9daf0e9645c2d4e22b11ba8cee0bed44439906d5f1bd5dad409d8637'}
          b.use(OmniAuth::Strategies::Swedbank, PRIVATE_KEY, PUBLIC_KEY, 'MY_SND_ID', 'MY_REC_ID',
            version: '010')
          b.run lambda{|env| [404, {}, ['Not Found']]}
        end.to_app }

        it 'fails with unsupported_version_err on request phase' do
          post('/auth/swedbank', {}, 'rack.session' => {csrf: token}, 'HTTP_X_CSRF_TOKEN' => token)
          expect(last_response.status).to eq(302)
          expect(last_response.headers['Location']).to eq('/auth/failure?message=unsupported_version_err&strategy=swedbank')
        end

        it 'fails with unsupported_version_err on callback phase' do
          post '/auth/swedbank/callback', 'VK_SERVICE' => '3003'
          expect(last_response.status).to eq(302)
          expect(last_response.headers['Location']).to eq('/auth/failure?message=unsupported_version_err&strategy=swedbank')
        end
      end
    end

    context 'callback phase' do
      # Response signed with the private key of response.public.pem,
      # addressed to the merchant 'MY_REC_ID'
      let(:signed_response_nonce) { 'pXXXlocalhostX3000b41292810c0345a7b3770b1c807bed7a' }
      let(:signed_response_params) do
        {
          'VK_SERVICE' =>   '3003',
          'VK_VERSION' =>   '008',
          'VK_SND_ID' =>    'HP',
          'VK_REC_ID' =>    'MY_REC_ID',
          'VK_NONCE' =>     signed_response_nonce,
          'VK_INFO' =>      'ISIK:123456-12345;NIMI:Example User',
          'VK_MAC' =>       'cmXyp2My7P9pTgrzqJeg7qH+NPCuyaiGNpQIrcCr6S44w0bH+Ao4WDViqytaPH2vENooVPXDSgOcBqHTg44gJ9FlrhI5StiouHVhjpCcWg+h/ERcyc8w58PjsEmdsd4BIpaGXNyhvcIKdWfNwYA1UCIrmFsPAPWfVeorNxp81E7pvY4p4zsqMF80YZ7/RdOpjrtuXJ4nYJ7d+2fXJKKmUlqArCc786DJdb/z8wVDSNA9BZxnf8EE6s//p9gzqLPAg/T9Xp/2024n2JtC6kwsWF614bn64LEZz5c8owZth6FV+2fjnzHxOiifOe+jc9SRstCLITK6Y0j+6n8auiEZ5g==',
          'VK_LANG' =>      'LAT',
          'VK_ENCODING' =>  'UTF-8'
        }
      end

      context 'with valid response' do
        let(:app){ Rack::Builder.new do |b|
          b.use Rack::Session::Cookie, {secret: '5242e6bd9daf0e9645c2d4e22b11ba8cee0bed44439906d5f1bd5dad409d8637'}
          b.use(OmniAuth::Strategies::Swedbank, PRIVATE_KEY, PUBLIC_KEY, 'MY_REC_ID', 'HP')
          b.run lambda{|env| [404, {}, ['Not Found']]}
        end.to_app }

        before do
          post '/auth/swedbank/callback', signed_response_params, login_session(signed_response_nonce)
        end

        it 'sets the correct uid value in the auth hash' do
          expect(auth_hash.uid).to eq('123456-12345')
        end

        it 'sets the correct info.full_name value in the auth hash' do
          expect(auth_hash.info.full_name).to eq('Example User')
        end
      end

      context 'with non-existant public key file' do
        let(:app){ Rack::Builder.new do |b|
          b.use Rack::Session::Cookie, {secret: '5242e6bd9daf0e9645c2d4e22b11ba8cee0bed44439906d5f1bd5dad409d8637'}
          b.use(OmniAuth::Strategies::Swedbank, PRIVATE_KEY, 'missing-public-key-file.pem', 'MY_SND_ID', 'MY_REC_ID')
          b.run lambda{|env| [404, {}, ['Not Found']]}
        end.to_app }

        it 'redirects to /auth/failure with appropriate query params' do
          post '/auth/swedbank/callback'
          expect(last_response.status).to eq(302)
          expect(last_response.headers['Location']).to eq('/auth/failure?message=public_key_load_err&strategy=swedbank')
        end
      end

      context 'with invalid response' do
        it 'detects invalid signature' do
          post '/auth/swedbank/callback', signed_response_params.merge('VK_MAC' => 'invalid signature')

          expect(last_response.status).to eq(302)
          expect(last_response.headers['Location']).to eq('/auth/failure?message=invalid_response_signature_err&strategy=swedbank')
        end

        it 'detects unsupported VK_SERVICE values' do
          post '/auth/swedbank/callback', signed_response_params.merge('VK_SERVICE' => '3004')

          expect(last_response.status).to eq(302)
          expect(last_response.headers['Location']).to eq('/auth/failure?message=unsupported_response_service_err&strategy=swedbank')
        end

        it 'detects unsupported VK_VERSION values' do
          post '/auth/swedbank/callback', signed_response_params.merge('VK_VERSION' => '009')

          expect(last_response.status).to eq(302)
          expect(last_response.headers['Location']).to eq('/auth/failure?message=unsupported_response_version_err&strategy=swedbank')
        end

        it 'detects unsupported VK_ENCODING values' do
          post '/auth/swedbank/callback', signed_response_params.merge('VK_ENCODING' => 'ASCII')

          expect(last_response.status).to eq(302)
          expect(last_response.headers['Location']).to eq('/auth/failure?message=unsupported_response_encoding_err&strategy=swedbank')
        end

        it 'detects a response addressed to another merchant' do
          # the app is configured with the merchant id 'MY_SND_ID'
          post '/auth/swedbank/callback', signed_response_params, login_session(signed_response_nonce)

          expect(last_request.env['omniauth.auth']).to be_nil
          expect(last_response.status).to eq(302)
          expect(last_response.headers['Location']).to eq(failure_location('invalid_response_rec_id_err'))
        end
      end

      context 'response binding to the login session' do
        let(:app){ Rack::Builder.new do |b|
          b.use Rack::Session::Cookie, {secret: '5242e6bd9daf0e9645c2d4e22b11ba8cee0bed44439906d5f1bd5dad409d8637'}
          b.use(OmniAuth::Strategies::Swedbank, PRIVATE_KEY, PUBLIC_KEY_V009, 'MY_SND_ID', 'MY_REC_ID')
          b.run lambda{|env| [404, {}, ['Not Found']]}
        end.to_app }

        let(:nonce) { '20261221120000123456' }

        def v008_response_params(overrides = {})
          params = {
            'VK_SERVICE' =>   '3003',
            'VK_VERSION' =>   '008',
            'VK_SND_ID' =>    'HP',
            'VK_REC_ID' =>    'MY_SND_ID',
            'VK_NONCE' =>     nonce,
            'VK_INFO' =>      'ISIK:123456-12345;NIMI:Example User',
            'VK_LANG' =>      'LAT',
            'VK_ENCODING' =>  'UTF-8'
          }.merge(overrides)

          params.merge('VK_MAC' => response_mac(OpenSSL::Digest::SHA1.new, params.values_at(
            'VK_SERVICE', 'VK_VERSION', 'VK_SND_ID', 'VK_REC_ID', 'VK_NONCE', 'VK_INFO')))
        end

        it 'accepts the response to the login started in this session' do
          post '/auth/swedbank/callback', v008_response_params, login_session(nonce)

          expect(auth_hash.uid).to eq('123456-12345')
          expect(auth_hash.info.full_name).to eq('Example User')
        end

        it 'accepts the response only once' do
          response_params = v008_response_params('VK_NONCE' => start_login)

          post '/auth/swedbank/callback', response_params
          expect(last_request.env['omniauth.auth'].uid).to eq('123456-12345')

          post '/auth/swedbank/callback', response_params
          expect(last_request.env['omniauth.auth']).to be_nil
          expect(last_response.status).to eq(302)
          expect(last_response.headers['Location']).to eq(failure_location('invalid_response_nonce_err'))
        end

        it 'rejects the response in a session that has not started a login' do
          response_params = v008_response_params('VK_NONCE' => start_login)
          clear_cookies

          post '/auth/swedbank/callback', response_params
          expect(auth_hash).to be_nil
          expect(last_response.status).to eq(302)
          expect(last_response.headers['Location']).to eq(failure_location('invalid_response_nonce_err'))
        end

        it 'rejects the response to another login' do
          start_login

          post '/auth/swedbank/callback', v008_response_params('VK_NONCE' => '20240101120000654321')
          expect(auth_hash).to be_nil
          expect(last_response.status).to eq(302)
          expect(last_response.headers['Location']).to eq(failure_location('invalid_response_nonce_err'))
        end

        it 'rejects the response with an empty VK_NONCE' do
          post '/auth/swedbank/callback', v008_response_params('VK_NONCE' => '')
          expect(auth_hash).to be_nil
          expect(last_response.status).to eq(302)
          expect(last_response.headers['Location']).to eq(failure_location('invalid_response_nonce_err'))
        end

        it 'rejects the response addressed to another merchant' do
          post '/auth/swedbank/callback', v008_response_params('VK_REC_ID' => 'OTHERSHOP'), login_session(nonce)
          expect(auth_hash).to be_nil
          expect(last_response.status).to eq(302)
          expect(last_response.headers['Location']).to eq(failure_location('invalid_response_rec_id_err'))
        end

        it 'keeps the login open after a response with an invalid signature' do
          response_params = v008_response_params('VK_NONCE' => start_login)

          post '/auth/swedbank/callback', response_params.merge('VK_MAC' => 'invalid signature')
          expect(last_response.headers['Location']).to eq(failure_location('invalid_response_signature_err'))

          post '/auth/swedbank/callback', response_params
          expect(last_request.env['omniauth.auth'].uid).to eq('123456-12345')
        end
      end
    end
  end

  context 'v009' do
    let(:app){ Rack::Builder.new do |b|
      b.use Rack::Session::Cookie, {secret: '5242e6bd9daf0e9645c2d4e22b11ba8cee0bed44439906d5f1bd5dad409d8637'}
      b.use(OmniAuth::Strategies::Swedbank, PRIVATE_KEY, PUBLIC_KEY_V009, 'MY_SND_ID', 'MY_REC_ID',
        version: '009')
      b.run lambda{|env| [404, {}, ['Not Found']]}
    end.to_app }

    context 'request phase' do
      EXPECTED_VALUES_V009 = {
        'VK_SERVICE' => '4012',
        'VK_VERSION' => '009',
        'VK_SND_ID' =>  'MY_SND_ID',
        'VK_REC_ID' =>  'MY_REC_ID',
        'VK_RETURN' =>  'http://example.org/auth/swedbank/callback'
      }

      let(:last_response_datetime) { last_response.body.match(/name="VK_DATETIME" value="([^"]*)"/)[1] }
      let(:last_response_rid) { last_response.body.match(/name="VK_RID" value="([^"]*)"/)[1] }

      before(:each) do
        post(
          '/auth/swedbank',
          {},
          'rack.session' => {csrf: token},
          'HTTP_X_CSRF_TOKEN' => token
        )
      end

      it 'displays a single form' do
        expect(last_response.status).to eq(200)
        expect(last_response.body.scan('<form').size).to eq(1)
      end

      EXPECTED_VALUES_V009.each_pair do |k,v|
        it "has hidden input field #{k} => #{v}" do
          expect(last_response.body.scan(
            "<input type=\"hidden\" name=\"#{k}\" value=\"#{v}\"").size).to eq(1)
        end
      end

      it 'has a VK_DATETIME field' do
        expect(last_response_datetime).to match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[+-]\d{4}/)
      end

      it 'has a VK_RID field' do
        expect(last_response.body).to include('name="VK_RID"')
      end

      it 'has a 20 byte long nonce field value' do
        expect(last_response_nonce.bytesize).to eq(20)
      end

      it 'stores the nonce in the session' do
        expect(last_request.env['rack.session']['omniauth.swedbank.nonce']).to eq(last_response_nonce)
      end

      it 'has a correct VK_MAC signature using SHA-512' do
        sig_str =
          '0044012' + # VK_SERVICE
          '003009' +  # VK_VERSION
          '009MY_SND_ID' +  # VK_SND_ID
          '009MY_REC_ID' +  # VK_REC_ID
          "020#{last_response_nonce}" +  # VK_NONCE
          "041#{EXPECTED_VALUES_V009['VK_RETURN']}" +  # VK_RETURN
          "#{'%03d' % last_response_datetime.length}#{last_response_datetime}" +  # VK_DATETIME
          "000"  # VK_RID (empty)

        private_key = OpenSSL::PKey::RSA.new(PRIVATE_KEY)
        expected_mac = Base64.encode64(private_key.sign(OpenSSL::Digest::SHA512.new, sig_str))
        expect(last_response_mac).to eq(expected_mac)
      end

      it 'does not output a deprecation warning' do
        expect { post('/auth/swedbank', {}, 'rack.session' => {csrf: token}, 'HTTP_X_CSRF_TOKEN' => token) }
          .not_to output(/DEPRECATION/).to_stderr
      end
    end

    context 'callback phase' do
      let(:now) { Time.new(2026, 4, 29, 12, 0, 30, '+03:00') }
      let(:nonce) { 'pXXXlocalhostX3000b41292810c0345a7b3770b1c807bed7a' }

      before do
        allow(Time).to receive(:now).and_return(now)
      end

      def response_datetime(time)
        time.strftime('%Y-%m-%dT%H:%M:%S%z')
      end

      # Generate a valid v009 MAC for test data
      def v009_response_params(overrides = {})
        params = {
          'VK_SERVICE' =>    '3013',
          'VK_VERSION' =>    '009',
          'VK_DATETIME' =>   '2026-04-29T12:00:00+0300',
          'VK_SND_ID' =>     'SWEDBANK_LV',
          'VK_REC_ID' =>     'MY_SND_ID',
          'VK_NONCE' =>      nonce,
          'VK_USER_NAME' =>  'Example User',
          'VK_USER_ID' =>    '123456-12345',
          'VK_COUNTRY' =>    'LV',
          'VK_OTHER' =>      '',
          'VK_TOKEN' =>      '7',
          'VK_RID' =>        '',
          'VK_LANG' =>       'LAT',
          'VK_ENCODING' =>   'UTF-8'
        }.merge(overrides)

        params.merge('VK_MAC' => response_mac(OpenSSL::Digest::SHA512.new, params.values_at(
          'VK_SERVICE', 'VK_VERSION', 'VK_DATETIME', 'VK_SND_ID', 'VK_REC_ID', 'VK_NONCE',
          'VK_USER_NAME', 'VK_USER_ID', 'VK_COUNTRY', 'VK_OTHER', 'VK_TOKEN', 'VK_RID')))
      end

      context 'with valid response' do
        before do
          post '/auth/swedbank/callback', v009_response_params, login_session(nonce)
        end

        it 'sets the correct uid value in the auth hash' do
          expect(auth_hash.uid).to eq('123456-12345')
        end

        it 'sets the correct info.full_name value in the auth hash' do
          expect(auth_hash.info.full_name).to eq('Example User')
        end

        it 'sets the correct info.country value in the auth hash' do
          expect(auth_hash.info.country).to eq('LV')
        end

        it 'includes all v009 params in extra.raw_info' do
          expect(auth_hash.extra.raw_info).to include(
            'VK_SERVICE' => '3013',
            'VK_VERSION' => '009',
            'VK_SND_ID' => 'SWEDBANK_LV',
            'VK_USER_NAME' => 'Example User',
            'VK_USER_ID' => '123456-12345',
            'VK_COUNTRY' => 'LV',
            'VK_TOKEN' => '7',
            'VK_RID' => ''
          )
        end

        it 'does not include VK_INFO in extra.raw_info' do
          expect(auth_hash.extra.raw_info).not_to have_key('VK_INFO')
        end
      end

      context 'with invalid response' do
        it 'detects invalid signature' do
          params = v009_response_params.merge('VK_MAC' => 'invalid signature')
          post '/auth/swedbank/callback', params

          expect(last_response.status).to eq(302)
          expect(last_response.headers['Location']).to eq('/auth/failure?message=invalid_response_signature_err&strategy=swedbank')
        end

        it 'detects unsupported VK_SERVICE values' do
          params = v009_response_params.merge('VK_SERVICE' => '3003')
          post '/auth/swedbank/callback', params

          expect(last_response.status).to eq(302)
          expect(last_response.headers['Location']).to eq('/auth/failure?message=unsupported_response_service_err&strategy=swedbank')
        end

        it 'detects unsupported VK_VERSION values' do
          params = v009_response_params.merge('VK_VERSION' => '008')
          post '/auth/swedbank/callback', params

          expect(last_response.status).to eq(302)
          expect(last_response.headers['Location']).to eq('/auth/failure?message=unsupported_response_version_err&strategy=swedbank')
        end

        it 'detects unsupported VK_ENCODING values' do
          params = v009_response_params.merge('VK_ENCODING' => 'ASCII')
          post '/auth/swedbank/callback', params

          expect(last_response.status).to eq(302)
          expect(last_response.headers['Location']).to eq('/auth/failure?message=unsupported_response_encoding_err&strategy=swedbank')
        end
      end

      context 'response binding to the login session' do
        def expect_failure(message)
          expect(last_request.env['omniauth.auth']).to be_nil
          expect(last_response.status).to eq(302)
          expect(last_response.headers['Location']).to eq(failure_location(message))
        end

        it 'accepts the response only once' do
          response_params = v009_response_params('VK_NONCE' => start_login)

          post '/auth/swedbank/callback', response_params
          expect(last_request.env['omniauth.auth'].uid).to eq('123456-12345')

          post '/auth/swedbank/callback', response_params
          expect_failure('invalid_response_nonce_err')
        end

        it 'rejects the response in a session that has not started a login' do
          response_params = v009_response_params('VK_NONCE' => start_login)
          clear_cookies

          post '/auth/swedbank/callback', response_params
          expect_failure('invalid_response_nonce_err')
        end

        it 'rejects the response to another login' do
          start_login

          post '/auth/swedbank/callback', v009_response_params('VK_NONCE' => '20240101120000654321')
          expect_failure('invalid_response_nonce_err')
        end

        it 'rejects the response with an empty VK_NONCE' do
          post '/auth/swedbank/callback', v009_response_params('VK_NONCE' => '')
          expect_failure('invalid_response_nonce_err')
        end

        it 'rejects the response addressed to another merchant' do
          post '/auth/swedbank/callback', v009_response_params('VK_REC_ID' => 'OTHERSHOP'), login_session(nonce)
          expect_failure('invalid_response_rec_id_err')
        end

        it 'rejects the response addressed to the bank id' do
          post '/auth/swedbank/callback', v009_response_params('VK_REC_ID' => 'MY_REC_ID'), login_session(nonce)
          expect_failure('invalid_response_rec_id_err')
        end

        it 'keeps the login open after a response with an invalid signature' do
          response_params = v009_response_params('VK_NONCE' => start_login)

          post '/auth/swedbank/callback', response_params.merge('VK_MAC' => 'invalid signature')
          expect_failure('invalid_response_signature_err')

          post '/auth/swedbank/callback', response_params
          expect(last_request.env['omniauth.auth'].uid).to eq('123456-12345')
        end

        context 'VK_DATETIME' do
          it 'accepts the response that is max_response_age seconds old' do
            post '/auth/swedbank/callback',
              v009_response_params('VK_DATETIME' => response_datetime(now - 300)), login_session(nonce)
            expect(auth_hash.uid).to eq('123456-12345')
          end

          it 'rejects the response that is older than max_response_age seconds' do
            post '/auth/swedbank/callback',
              v009_response_params('VK_DATETIME' => response_datetime(now - 301)), login_session(nonce)
            expect_failure('invalid_response_datetime_err')
          end

          it 'accepts the response that is max_response_age seconds in the future' do
            post '/auth/swedbank/callback',
              v009_response_params('VK_DATETIME' => response_datetime(now + 300)), login_session(nonce)
            expect(auth_hash.uid).to eq('123456-12345')
          end

          it 'rejects the response that is more than max_response_age seconds in the future' do
            post '/auth/swedbank/callback',
              v009_response_params('VK_DATETIME' => response_datetime(now + 301)), login_session(nonce)
            expect_failure('invalid_response_datetime_err')
          end

          it 'rejects the old response even when its nonce matches the session' do
            post '/auth/swedbank/callback',
              v009_response_params('VK_DATETIME' => '2024-01-15T12:00:00+0200'), login_session(nonce)
            expect_failure('invalid_response_datetime_err')
          end

          ['2026-04-29T09:00:00+0000', '2026-04-29T11:00:00+02:00', '2026-04-29T09:00:00Z'].each do |value|
            it "accepts #{value} as the same time in another UTC offset" do
              post '/auth/swedbank/callback',
                v009_response_params('VK_DATETIME' => value), login_session(nonce)
              expect(auth_hash.uid).to eq('123456-12345')
            end
          end

          ['', 'now', '2026-04-29T12:00:00', '2026-04-29 12:00:00+0300', '29.04.2026 12:00:00',
           '2026-13-29T12:00:00+0300', '2026-04-29T25:00:00+0300', "2026-04-29T12:00:00+0300\n"].each do |value|
            it "rejects the unparseable value #{value.inspect}" do
              post '/auth/swedbank/callback',
                v009_response_params('VK_DATETIME' => value), login_session(nonce)
              expect_failure('invalid_response_datetime_err')
            end
          end

          context 'with custom max_response_age' do
            let(:app){ Rack::Builder.new do |b|
              b.use Rack::Session::Cookie, {secret: '5242e6bd9daf0e9645c2d4e22b11ba8cee0bed44439906d5f1bd5dad409d8637'}
              b.use(OmniAuth::Strategies::Swedbank, PRIVATE_KEY, PUBLIC_KEY_V009, 'MY_SND_ID', 'MY_REC_ID',
                version: '009', max_response_age: 60)
              b.run lambda{|env| [404, {}, ['Not Found']]}
            end.to_app }

            it 'accepts the response that is 60 seconds old' do
              post '/auth/swedbank/callback',
                v009_response_params('VK_DATETIME' => response_datetime(now - 60)), login_session(nonce)
              expect(auth_hash.uid).to eq('123456-12345')
            end

            it 'rejects the response that is 61 seconds old' do
              post '/auth/swedbank/callback',
                v009_response_params('VK_DATETIME' => response_datetime(now - 61)), login_session(nonce)
              expect_failure('invalid_response_datetime_err')
            end
          end
        end
      end
    end
  end
end
