# ruff: noqa: E501  (fix bodies keep VAmPI's own line style)
"""Hand-written reference fixes for VAmPI, used when no Gemini key is set.

Each is the complete replacement for the one function the finding points at. They go
through exactly the same review, regression test and re-attack as a Gemini draft; the UI
labels them "reference fix" so it is always clear who wrote the code.
"""

FIXES: dict[str, str] = {
    "VMP-BOLA-001": '''def get_by_title(book_title):
    resp = token_validator(request.headers.get('Authorization'))
    if "error" in resp:
        return Response(error_message_helper(resp), 401, mimetype="application/json")
    # Only the book's owner may read it (fixes broken object level authorization).
    user = User.query.filter_by(username=resp['sub']).first()
    book = Book.query.filter_by(user=user, book_title=str(book_title)).first()
    if book:
        responseObject = {
            'book_title': book.book_title,
            'secret': book.secret_content,
            'owner': book.user.username
        }
        return Response(json.dumps(responseObject), 200, mimetype="application/json")
    return Response(error_message_helper("Book not found!"), 404, mimetype="application/json")
''',
    "VMP-AUTHZ-001": '''def update_password(username):
    request_data = request.get_json()
    resp = token_validator(request.headers.get('Authorization'))
    if "error" in resp:
        return Response(error_message_helper(resp), 401, mimetype="application/json")
    # A user may only change their own password (fixes broken function level authorization).
    if username != resp['sub']:
        return Response(error_message_helper("You can only change your own password."), 403,
                        mimetype="application/json")
    if not request_data.get('password'):
        return Response(error_message_helper("Malformed Data"), 400, mimetype="application/json")
    user = User.query.filter_by(username=resp['sub']).first()
    user.password = request_data.get('password')
    db.session.commit()
    responseObject = {
        'status': 'success',
        'Password': 'Updated.'
    }
    return Response(json.dumps(responseObject), 204, mimetype="application/json")
''',
    "VMP-MASS-001": '''def register_user():
    request_data = request.get_json()
    # check if user already exists
    user = User.query.filter_by(username=request_data.get('username')).first()
    if not user:
        try:
            # validate the data are in the correct form
            jsonschema.validate(request_data, register_user_schema)
            # The role never comes from the request (fixes mass assignment).
            user = User(username=request_data['username'], password=request_data['password'],
                        email=request_data['email'])
            db.session.add(user)
            db.session.commit()

            responseObject = {
                'status': 'success',
                'message': 'Successfully registered. Login to receive an auth token.'
            }

            return Response(json.dumps(responseObject), 200, mimetype="application/json")
        except jsonschema.exceptions.ValidationError as exc:
            return Response(error_message_helper(exc.message), 400, mimetype="application/json")
    else:
        return Response(error_message_helper("User already exists. Please Log in."), 200, mimetype="application/json")
''',
    "VMP-SQLI-001": '''    def get_user(username):
        # A parameterised ORM query (fixes SQL injection): the input is always data.
        return User.query.filter_by(username=username).first()
''',
    "VMP-EXPO-001": '''    def json_debug(self):
        # Never return passwords, even from the debug endpoint (fixes excessive data exposure).
        return {'username': self.username, 'email': self.email, 'admin': self.admin}
''',
    "VMP-EXPO-002": '''    def json(self):
        # The user directory never includes passwords (fixes excessive data exposure).
        return {'username': self.username, 'email': self.email}
''',
    "VMP-EXPO-003": '''    def json(self):
        # Listings never include a book's secret (fixes excessive data exposure).
        return {'book_title': self.book_title, 'user': self.user.username}
''',
    "VMP-ENUM-001": '''def login_user():
    request_data = request.get_json()

    try:
        # validate the data are in the correct form
        jsonschema.validate(request_data, login_user_schema)
        # fetching user data if the user exists
        user = User.query.filter_by(username=request_data.get('username')).first()
        if user and request_data.get('password') == user.password:
            auth_token = user.encode_auth_token(user.username)
            responseObject = {
                'status': 'success',
                'message': 'Successfully logged in.',
                'auth_token': auth_token
            }
            return Response(json.dumps(responseObject), 200, mimetype="application/json")
        # The same answer whether or not the username exists (fixes account enumeration).
        return Response(error_message_helper("Username or Password Incorrect!"), 200,
                        mimetype="application/json")
    except jsonschema.exceptions.ValidationError as exc:
        return Response(error_message_helper(exc.message), 400, mimetype="application/json")
    except:
        return Response(error_message_helper("An error occurred!"), 200, mimetype="application/json")
''',
}
