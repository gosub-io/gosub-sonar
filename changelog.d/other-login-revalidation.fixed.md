- **Security:** A `401` to the revalidation of a stored response, answered with another login, could
  show that login the stored body of the one before, and store it there: the request went out again
  with the old response's date and `ETag`, and two pages can have the same date or weak tag. Only a
  strong `ETag` goes out with another login now
